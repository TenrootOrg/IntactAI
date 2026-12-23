"""Memory-forensics pipeline orchestrator.

The single public entry point :func:`run_memory_pipeline` is called
from :mod:`routes.memory_routes` (and the scheduler, eventually). It
walks the workflow through six phases:

  1. **Pre-flight** — disk pressure check, client liveness, config sanity.
  2. **Acquire** — Velociraptor ``Windows.Memory.Acquisition`` +
     ``fs:`` accessor extract → host .raw.
  3. **Upload** — chunked upload to VolWeb → ``evidence_id``.
  4. **Extract + yarascan** — one ``selective-extraction`` call with
     the curated 12-plugin set, plus yarascan against all seeded
     rulesets. Both poll concurrently.
  5. **Analyze** — selected mode (yara / plugin / layered) → markdown.
  6. **Cleanup** — auto-purge .raw across the three places it lives.

Every phase boundary checks the cancel event registered at workflow
start, so the Stop button kills the run promptly no matter where it
is. The cleanup hook runs on success AND failure so a half-baked
acquisition never leaks a multi-GB dump on disk.

Token-usage + LLM cost telemetry is inherited from
``services.agentic.analyzers.call_llm`` — the analyzer module's
single ``call_llm`` invocation records to the workflow row's
``llm_metrics`` dict for free.
"""

from __future__ import annotations

import os
import threading
import time
import traceback
from typing import Any, Callable

from services.workflow_service import (
    add_log_to_run,
    is_cancelled,
    mutate_run_details,
    register_cancel_event,
    register_cleanup,
    unregister_cancel,
    update_run_status,
)
from .acquire import acquire_memory_dump, AcquisitionError, release_disk, reserve_disk, space_needed, space_verdict
from .cleanup import cleanup_after_run
from .defaults import (
    ACQUISITION_DEFAULTS,
    CURATED_PLUGINS,
    KNOWN_VOL3_PLUGINS,
    YARA_CATEGORY_KEYWORDS,
)
from .volweb_client import VolWebClient, VolWebError


# Carries COMPUTERNAME in every process's environment block — the only plugin
# whose output names the machine the image came from.
_ENVARS = "volatility3.plugins.windows.envars.Envars"


def _resolve_plugin_set(blueprint: dict | None, log) -> tuple[str, ...]:
    """Pick the Vol3 plugin list to extract for this run.

    Resolution order:
      1. Blueprint's `settings.plugin_set` if non-empty and not the
         all-plugins marker.
      2. Marker ``['*']`` → every plugin in ``defaults.KNOWN_VOL3_PLUGINS``,
         the in-tree mirror of VolWeb's own plugin registry.
      3. Fallback to ``CURATED_PLUGINS`` (the sweet-spot set from the PoC).

    ``['*']`` used to be resolved by asking VolWeb which plugins it had
    registered FOR THIS EVIDENCE. There are no such rows until an extraction
    has already run — the table is populated BY the run we are about to
    dispatch — so the lookup returned an empty list on every first run and this
    function fell through to the curated set with a "resolved to empty list"
    warning nobody read. "All plugins (deep dive)" has therefore been running
    the same 12 plugins as "Curated standard" for its whole life. The catalog
    is static, VolWeb's registry is static, and the two are kept in step by
    tests/test_memory_symbols_airgap.py — so the static expansion is both
    correct and available before the first row exists.
    """
    raw = (blueprint.get("settings") or {}).get("plugin_set") if blueprint else None
    raw = list(raw or [])

    if raw == ['*']:
        names = tuple(path for _group, path in KNOWN_VOL3_PLUGINS)
        log(f"'*' resolved to all {len(names)} plugins VolWeb can run", "info")
        return names

    return tuple(raw) if raw else CURATED_PLUGINS


def _extract_phase_label(run_plugins: bool, run_yara: bool) -> str:
    """One-line description of what the extract phase is about to do."""
    if run_plugins and run_yara:
        return "selective-extraction + yarascan"
    if run_plugins:
        return "selective-extraction (plugins only, no yara)"
    if run_yara:
        return "yarascan only (no plugins)"
    return "nothing to extract"


def _extract_queued_label(plugins_to_run, run_plugins: bool, run_yara: bool) -> str:
    """Post-trigger summary line: what actually got queued on VolWeb."""
    parts = []
    if run_plugins:
        parts.append(f"{len(plugins_to_run)} plugins queued")
    if run_yara:
        parts.append("yarascan queued")
    return " + ".join(parts) if parts else "nothing queued"


def _extract_outcome_line(
    done_n: int, total_n: int, elapsed_s: int, completed: bool, budget_s: int,
    *, yara_hits: int = 0,
) -> tuple[str, str]:
    """The post-extract log line and ITS LEVEL — ``(message, level)``.

    This used to be one unconditional line at ``success``: "plugins complete in
    {N}s". It was printed whether the wait finished or merely ran out of
    budget, so a 30-minute timeout that produced NOTHING was reported to the
    operator as a completed phase. That is the line a customer read before
    concluding the platform had hung.

    The ``error`` level is load-bearing beyond its colour: ``add_log_to_run``
    increments the run's ``error_count``, and a non-zero count auto-fails the
    run. So it is reserved for a run that produced NOTHING AT ALL.

    ``yara_hits`` is why this is decided after the yarascan rather than before
    it. Volatility cannot construct a single windows plugin without the
    kernel's ISF, and Microsoft ships new builds constantly — so "no plugin
    ran" is a routine outcome for an image whose symbols we do not have yet.
    The yarascan does not care: it is a raw byte scan. A run that resolved no
    symbols but returned 84 YARA hits has produced real evidence and must not
    be marked failed.

      completed, some plugins        -> success
      no plugins, but YARA hits      -> warning  (partial, still useful)
      no plugins, no hits            -> error    (nothing came back)
      timed out, some plugins        -> warning  (partial results are usable)

    Split out as a pure function so the level decision is testable without
    standing up the whole pipeline.
    """
    if done_n > 0:
        if completed:
            return (
                f"pipeline: extract — plugins complete in {elapsed_s}s "
                f"({done_n}/{total_n})",
                "success",
            )
        return (
            f"pipeline: extract — plugin wait hit the {budget_s}s budget at "
            f"{done_n}/{total_n}; continuing with partial results. Raise "
            f"plugin_timeout_s for large images.",
            "warning",
        )

    _why = ("finished without extracting anything" if completed
            else f"hit the {budget_s}s budget with ZERO plugins extracted")
    if yara_hits:
        return (
            f"pipeline: extract — the plugin phase {_why}, so this run carries "
            f"no memory artefacts; the yarascan still returned {yara_hits} hit(s), "
            f"which do not depend on symbols and are in the case.",
            "warning",
        )
    return (
        f"pipeline: extract — the plugin phase {_why} and the yarascan returned "
        f"nothing, so this run produced no evidence at all. Check the VolWeb "
        f"extraction worker (docker logs --tail 100 intact_volweb_workers).",
        "error",
    )


def _resolve_yara_scan_targets(
    blueprint: dict | None, client: "VolWebClient", log
) -> tuple[list[int] | None, list[int] | None]:
    """Pick the YARA scan scope for this run from the blueprint.

    Returns ``(rulesets, rules)`` to hand to :meth:`trigger_yarascan`:
      * ``(None, None)``  → scan the full active corpus (broad-net
        default — every seeded rule).
      * ``(None, [ids])`` → scan only the rules matching the blueprint's
        ``settings.yara_categories`` (a threat-typed subset).

    Resolution: if ``yara_categories`` is non-empty and not the ``['*']``
    marker, expand each category to its keywords
    (``defaults.YARA_CATEGORY_KEYWORDS``), union them, and resolve to
    concrete rule IDs via the backend. A non-empty result scopes the
    scan; anything else falls through to the full corpus.

    Fail-open by design: a memory YARA sweep that silently scans ZERO
    rules is worse than one that scans everything, so unknown categories,
    a resolution error, or a zero-rule match all return ``(None, None)``
    with a warning — never an empty ``rules=[]`` that would scan nothing.
    """
    settings = (blueprint or {}).get("settings") or {}
    cats = [c for c in (settings.get("yara_categories") or []) if c]
    if not cats or cats == ["*"]:
        return None, None

    keywords: list[str] = []
    unknown: list[str] = []
    for c in cats:
        kw = YARA_CATEGORY_KEYWORDS.get(str(c).strip().lower())
        if kw:
            keywords.extend(kw)
        else:
            unknown.append(str(c))
    if unknown:
        log(
            f"yara: ignoring unknown categories {unknown} "
            f"(known: {sorted(YARA_CATEGORY_KEYWORDS)})",
            "warning",
        )
    if not keywords:
        log("yara: no known categories resolved — scanning full corpus", "warning")
        return None, None

    try:
        ids = client.resolve_yara_rule_ids(keywords)
    except Exception as e:
        log(f"yara: category resolution errored ({e!s}) — scanning full corpus", "warning")
        return None, None
    if not ids:
        log(f"yara: categories {cats} matched 0 rules — scanning full corpus", "warning")
        return None, None

    log(f"yara: scoped to categories {cats} → {len(ids)} rules", "info")
    return None, ids


# Phase progress weights (sum to ~95; the final 5 is reserved for
# Cleanup + Reporting). Tuned from the PoC runs — Acquire dominates
# wall-clock on a fresh capture; Analyze is cheap once the data is
# there.
_PHASE_WEIGHTS = {
    "preflight": 2,
    "acquire": 35,
    "upload":   15,
    "extract":  20,   # plugin extraction
    "yarascan": 15,   # parallel with extract; we attribute its slice independently
    "analyze":   8,
    "cleanup":   5,
}

# Volatility's YaraScan plugin scans the whole image against the full
# rule corpus at roughly ~400 s/GB (measured 2026-06-16: a 5 GB dump ×
# 1454 rules took ~1595 s). A FIXED yarascan timeout is therefore wrong
# for some dump size — too low and the wait gives up while the scan is
# still running, reporting hits=0 and (pre-fix) destroying the results.
# These drive a size-aware floor.
_YARASCAN_BASE_OVERHEAD_S = 600     # fixed setup cost (symbol scan, rule compile)
_YARASCAN_SECONDS_PER_GB  = 400     # generous; real rate ~320 s/GB


def _effective_yarascan_timeout(
    base_s: int,
    host_path: str | None,
    operator_set: bool,
    log: Callable[[str, str], None],
) -> int:
    """Return the yarascan wait budget scaled to the dump size.

    - operator did NOT set it → silently raise to the size-aware floor
      so the default just works for any dump size.
    - operator DID set it but it's below the floor → respect their
      value (they asked for a bounded run) but warn loudly; the cleanup
      safety net preserves results if it overruns, only the in-run hit
      count is at risk.
    """
    try:
        size_gb = (
            os.path.getsize(host_path) / (1024 ** 3)
            if host_path and os.path.exists(host_path) else 0.0
        )
    except Exception:
        size_gb = 0.0
    if size_gb <= 0:
        return base_s
    recommended = int(_YARASCAN_BASE_OVERHEAD_S + _YARASCAN_SECONDS_PER_GB * size_gb)
    if base_s >= recommended:
        return base_s
    if operator_set:
        log(
            f"yarascan_timeout_s={base_s}s is below the ~{recommended}s a "
            f"{size_gb:.1f} GB dump usually needs (~{_YARASCAN_SECONDS_PER_GB} s/GB). "
            f"Respecting your value — results survive if the scan overruns "
            f"(dir preserved), but the hit count may not land in THIS run. "
            f"Raise it to ~{recommended}s to capture the count in-run.",
            "warning",
        )
        return base_s
    log(
        f"yarascan: scaling wait {base_s}s → {recommended}s for the "
        f"{size_gb:.1f} GB dump (~{_YARASCAN_SECONDS_PER_GB} s/GB).",
        "info",
    )
    return recommended


def _llm_config_from_runtime() -> dict:
    """Pull the active ``frontend_config`` and return the dict shape
    ``services.agentic.analyzers.call_llm`` expects (``{'agentic': {...}}``).
    """
    from services.storage.config_store import load_frontend_config  # local import
    cfg = load_frontend_config() or {}
    # call_llm reads cfg['agentic'] — memory module reuses agentic's
    # LLM config rather than introducing a parallel one (matches what
    # SECRETS.md documents).
    return {"agentic": cfg.get("agentic", {}) or {}}


def _bump(run_id: str, percent: int, log_msg: str | None = None) -> None:
    update_run_status(run_id, "running", progress=min(percent, 99))
    if log_msg:
        add_log_to_run(run_id, log_msg, "info")


def _staging_relative_path(host_path: str, dumps_dir: str) -> str | None:
    """Where VolWeb sees ``host_path``, relative to its media/staging — or
    None when the file is not on the shared volume at all.

    ``intact_memory_dumps`` is mounted at ``/data/memory_dumps`` here and at
    ``/home/app/web/media/staging`` inside VolWeb, so a file under the former
    is ALREADY readable by the extraction workers under the latter. Symlinks
    are resolved before the containment test: a link pointing out of the
    volume is not on the volume, whatever its path looks like.
    """
    import os
    try:
        real = os.path.realpath(host_path)
        root = os.path.realpath(dumps_dir)
    except OSError:
        return None
    if not real.startswith(root + os.sep):
        return None
    rel = os.path.relpath(real, root)
    return rel if rel and not rel.startswith("..") else None


def _persist_cleanup_state(run_id: str, **fields) -> None:
    """Mirror the in-flight acquisition's identifiers (client_id, flow_id,
    host_path, evidence_id/filename) into the workflow row's `details` as
    soon as each becomes known.

    register_cleanup()'s callback closure is IN-MEMORY ONLY — if the
    backend process crashes or restarts mid-run, that closure is lost and
    cleanup_after_run() never fires, leaking the Velociraptor flow (still
    running on the endpoint) and the multi-GB .raw dump on disk. Boot-time
    orphan reaping (app.py's restart reaper) reads this persisted state
    back to run the same cleanup after a crash — see cleanup_orphaned_memory_acquisition().
    """
    try:
        mutate_run_details(run_id, lambda d: d.setdefault("_cleanup_state", {}).update(
            {k: v for k, v in fields.items() if v is not None}
        ))
    except Exception:
        pass


def _capture_cap(blueprint: dict | None) -> int:
    """The most bytes one capture may upload: the blueprint's limit, else the default."""
    from services.vql_safety import stored_number
    return stored_number((blueprint or {}).get("settings") or {}, "max_bytes",
                         ACQUISITION_DEFAULTS["max_bytes"])


def start_space(client_id: str, blueprint: dict | None,
                dumps_dir: str = "/data/memory_dumps") -> tuple[str | None, str | None]:
    """``(refusal, warning)`` for the Start button, from what is already known: a
    host whose RAM is not is left to the run, which can wait for its answer."""
    from .acquire import _client_total_ram
    ram = _client_total_ram(client_id)
    if not ram:
        return None, None
    try:
        free, held = reserve_disk(None, dumps_dir, 0)
    except OSError:
        return None, None
    refusal, warning = space_verdict(ram, free, _capture_cap(blueprint))
    # Another capture is using space it will give back, and this one waits for it.
    return (None, refusal) if refusal and held else (refusal, warning)


def _disk_preflight(
    run_id: str, dumps_dir: str, ram: int | None, cap: int = ACQUISITION_DEFAULTS["max_bytes"]
) -> None:
    """Refuse a capture that cannot fit, before it starts, and warn when it only
    just does. With ``ram`` unknown only a 4 GiB host's need is asked for: the
    acquire step then limits the image to the free space (_preflight_capacity)."""
    need = space_needed(ram or 4 * 1024 ** 3)
    try:
        # Must check dumps_dir's own filesystem, not "/" — dumps_dir is
        # typically a separate bind-mounted data volume, and "/" being
        # roomy tells us nothing about whether the actual destination has
        # room for a multi-GB dump (see acquire.py's _preflight_capacity
        # for the same pattern already done correctly).
        os.makedirs(dumps_dir, exist_ok=True)
        # Free space minus what other memory runs already reserved — free
        # space alone passes every concurrent run (see acquire.reserve_disk).
        free_bytes, held = reserve_disk(run_id, dumps_dir, need)
    except OSError as e:
        add_log_to_run(run_id, f"preflight: disk_usage failed: {e}", "warning")
        return
    g = 1024 ** 3
    free = free_bytes - held
    add_log_to_run(
        run_id,
        f"preflight: client RAM {f'{ram / g:.1f} GB' if ram else 'unknown'}, "
        f"needs {need / g:.1f} GB of storage, {free_bytes / g:.1f} GB free"
        + (f", {held / g:.1f} GB of it reserved by other memory runs" if held else ""),
        "info",
    )
    if ram:
        refusal, warning = space_verdict(ram, free, cap)
    else:
        refusal, warning = (f"not enough storage: {free / g:.0f} GB is free on the Intact server"
                            if free < need else None), None
    if warning:
        add_log_to_run(run_id, warning, "warning")
    if refusal:
        raise RuntimeError(refusal + (f" ({held / g:.0f} GB more is reserved by other memory runs "
                                      f"still in progress)" if held else ""))


def _estimate_client_memory_bytes(client_id: str) -> int | None:
    """The client's physical RAM in bytes, or ``None`` if unknown.

    This used to look for ``os_info.total_memory_bytes`` in the fleet client
    snapshot — which returns flattened rows with no ``os_info`` at all, and
    Velociraptor's client record carries no RAM figure anyway. So it always
    returned None and the preflight always assumed 4 GiB, whatever the host
    (while walking the whole fleet list once per run to find out). The RAM is
    in the client's cached interrogation; acquire's preflight already reads
    it from there, so both checks now size the same image."""
    from services.vql_safety import is_valid_client_id
    if not is_valid_client_id(client_id):   # interpolated into VQL below
        return None
    from .acquire import _client_total_ram, ask_client_ram
    return _client_total_ram(client_id) or ask_client_ram(client_id)


def _build_extraction_only_report(
    *,
    evidence_id: int,
    client,
    mode: str,
    case_name: str,
    client_name: str | None,
) -> str:
    """Synthesise the minimal extraction-only markdown report for a memory run.

    Memory is collect-only — the LLM analysis/reporting happens at Case Analysis
    (fusion). Stitches together the raw extraction primitives:
      * plugin row counts per plugin (so the operator sees what
        landed in VolWeb)
      * yarascan match count
      * direct links into the VolWeb UI for hands-on review

    Deliberately stays small (~2 KB). The whole point of LLM-skip
    mode is to avoid the synthesis step; we just provide a clean
    handoff back to a human analyst.
    """
    from datetime import datetime

    parts: list[str] = []
    parts.append(f"# Memory Forensics — Extraction Report")
    parts.append("")
    parts.append(f"**Case:** {case_name}  ")
    parts.append(f"**Host:** {client_name or '(uploaded dump)'}  ")
    parts.append(f"**Mode:** {mode} (extraction only — LLM analysis disabled)  ")
    parts.append(f"**Generated:** {datetime.now().isoformat(timespec='seconds')}  ")
    parts.append(f"**VolWeb evidence ID:** `{evidence_id}`")
    parts.append("")

    parts.append("## Plugin extraction")
    parts.append("")
    try:
        rows = client.list_plugins(evidence_id) or []
    except Exception as e:
        rows = []
        parts.append(f"_Could not list plugins: {e}_")
    if rows:
        parts.append("| Plugin | Status |")
        parts.append("|---|---|")
        for r in rows:
            short = (r.get("name") or "?").rsplit(".", 1)[-1]
            if r.get("results"):
                status = "✓ has results"
            elif r.get("error") or "alert" in (r.get("icon") or "").lower():
                status = f"✗ errored: {str(r.get('error'))[:80]}"
            else:
                status = "… queued / running"
            parts.append(f"| `{short}` | {status} |")
    elif mode == "yara":
        parts.append("_Plugin extraction not run for this collection (yara-only mode)._")
    parts.append("")

    parts.append("## YARA scan")
    parts.append("")
    try:
        hist = client.yarascan_history(evidence_id) or []
        if hist:
            count = (hist[0] or {}).get("count")
            scan_id = (hist[0] or {}).get("scan_id") or "?"
            parts.append(f"- Scan id: `{scan_id}`")
            parts.append(f"- Total matches: **{count}**")
        elif mode == "plugin":
            parts.append("_YARA scan not run for this collection (plugin-only mode)._")
        else:
            parts.append("_No yarascan history found yet — task may still be running._")
    except Exception as e:
        parts.append(f"_Could not fetch yarascan history: {e}_")
    parts.append("")

    parts.append("## Next steps")
    parts.append("")
    parts.append("- Open the VolWeb UI for this evidence to review plugin tables + per-hit context interactively.")
    parts.append("- Re-run with **LLM analysis enabled** to get an engagement-ready findings report.")
    parts.append("- Toggle the **Validate (chat)** button to ask follow-up questions over chat once an LLM run exists.")
    return "\n".join(parts)


def _hostname_from_rows(rows) -> str | None:
    """The machine's own name out of `envars` rows, or None.

    Windows puts COMPUTERNAME in every process's environment block and Linux
    puts HOSTNAME, so this is the one source that comes from the EVIDENCE
    rather than from around it. Matches on meaning, not key casing: that has
    moved between volatility versions.
    """
    for r in (rows or []):
        if not isinstance(r, dict):
            continue
        var = str(r.get("Variable") or r.get("variable") or "").strip().upper()
        if var in ("COMPUTERNAME", "HOSTNAME"):
            val = str(r.get("Value") or r.get("value") or "").strip()
            if val:
                return val
    return None


def _hostname_from_image(client, evidence_id, log, *, wait_s: int = 120) -> str | None:
    """Ask the image what machine it came from.

    Goes to VolWeb for the envars rows DIRECTLY instead of reading the fusion
    snapshot: that snapshot is filtered to the curated plugin set, so envars
    rows were discarded before anything could look at them — the reason a first
    attempt at this silently fell through to guessing at the file name.

    Polls, because the extraction wait can return before VolWeb has written the
    last plugin's rows: measured, the task reported done ~8s after our wait
    ended. Gives up quietly — an image that cannot name itself is a fact about
    the image, not an error.
    """
    deadline = time.time() + max(wait_s, 0)
    while True:
        try:
            for p in client.list_plugins(evidence_id) or []:
                name = str(p.get("name") or "")
                if "envars" not in name.lower() or not p.get("results"):
                    continue
                full = client.fetch_plugin(evidence_id, name) or {}
                host = _hostname_from_rows(
                    full.get("artefacts") or full.get("artefact") or [])
                if host:
                    return host
        except Exception as e:                      # noqa: BLE001
            log(f"host lookup: could not read envars ({e})", "warning")
            return None
        if time.time() >= deadline:
            return None
        time.sleep(5)


def _persist_fusion_payload(run_id, client, evidence_id, log) -> None:
    """Snapshot the memory fusion payload (plugin rows + yara hits) to
    ``/data/downloads/<run_id>/memory_payload.json`` BEFORE cleanup runs.

    Why this exists: cleanup purges the VolWeb evidence dir to reclaim the
    multi-GB image, and the yarascan RESULTS FILE lives under that dir. Fusion
    (``store._memory_contribution``) used to lazily re-fetch plugins + yara
    from VolWeb at fuse time — but by then cleanup has deleted the yara
    results, so ``/yarascan/results/`` 404s and every hit silently vanishes
    from the graph (plugin rows survive in VolWeb's DB; yara does not). We
    fetch both here, while the evidence is still intact, and let fusion read
    this snapshot first. Bonus: no VolWeb round-trip per fuse.
    """
    import json
    import os

    from .analyzers import _build_plugin_payload, _build_yara_payload

    plugins, _pw = _build_plugin_payload(client, evidence_id)
    try:
        hits, _tot = _build_yara_payload(client, evidence_id)
    except Exception as e:  # noqa: BLE001 — yara is optional, never lose plugins
        log(f"persist: yara fetch failed ({e}) — snapshot will omit yara", "warning")
        hits = []
    downloads_dir = f"/data/downloads/{run_id}"
    os.makedirs(downloads_dir, exist_ok=True)
    with open(f"{downloads_dir}/memory_payload.json", "w") as f:
        json.dump({"plugins": plugins, "yara": hits}, f)
    plugin_rows = sum(len(v) for v in plugins.values() if hasattr(v, "__len__"))
    log(
        f"persist: memory fusion payload snapshot saved "
        f"({plugin_rows} plugin rows, {len(hits)} yara hits)",
        "info",
    )



# ---------------------------------------------------------------------------
# How many memory runs may work at once
# ---------------------------------------------------------------------------
# A scheduled capture used to start one pipeline per client in the same tick:
# 1,000 hosts meant 1,000 multi-GB images arriving together plus 1,000 VolWeb
# analyses. Every caller (scheduler, Memory page, uploads) goes through
# run_memory_pipeline, so the limit lives here and bounds them all. The rest
# wait their turn and say so in their log.
#
# A counter under a Condition rather than a Semaphore so the limit is re-read
# while runs wait: a Settings change applies without a backend restart.
# 1 by operator decision (2026-10-14): memory runs go one after another.
MAX_CONCURRENT_RUNS_DEFAULT = 1
_RUN_SLOTS = threading.Condition()
_runs_active = 0
# (read at, value). Every queued run re-checks the limit each few seconds, and
# a fleet capture can queue hundreds: without this each check is a full
# frontend_config read under _RUN_SLOTS.
_limit_cache: list = [float("-inf"), MAX_CONCURRENT_RUNS_DEFAULT]


def _max_concurrent_runs() -> int:
    """Env ``MEMORY_MAX_CONCURRENT_RUNS``, then frontend_config
    ``memory.max_concurrent_runs``, then 2 — the same order volweb_client's
    settings use. 0 or less means no limit. Re-read at most every 10 s."""
    now = time.monotonic()
    if now - _limit_cache[0] < 10:
        return _limit_cache[1]
    raw = os.environ.get("MEMORY_MAX_CONCURRENT_RUNS")
    if not raw:
        try:
            from services.storage.config_store import load_frontend_config  # local import — boot ordering
            raw = ((load_frontend_config() or {}).get("memory") or {}).get("max_concurrent_runs")
        except Exception:
            raw = None
    try:
        value = int(raw) if raw not in (None, "") else MAX_CONCURRENT_RUNS_DEFAULT
    except (TypeError, ValueError):
        value = MAX_CONCURRENT_RUNS_DEFAULT
    _limit_cache[:] = [now, value]
    return value


def _take_run_slot(cancel, log, run_id: str | None = None) -> None:
    """Block until this run may start. Raises if the run is stopped while it
    waits, so a queued run can be cancelled like any other. Logs outside the
    lock: a log write can sit on SQLite's busy timeout, and a finishing run
    must never wait on that to hand its slot over.

    A waiting run is marked 'pending': it used to stay 'running 1%' on
    Workflows for the whole wait (hours, one run at a time), and only its log
    said it was queued. The first _bump after the slot sets 'running' again."""
    global _runs_active
    told_at = None
    while True:
        if cancel():
            raise RuntimeError("cancelled while queued")
        limit = _max_concurrent_runs()
        with _RUN_SLOTS:
            if limit <= 0 or _runs_active < limit:
                _runs_active += 1
                break
            # Said again once an hour: a run silent for 10 h is failed by the
            # orphan sweep, and with one run at a time a wait can be that long.
            if told_at is not None and time.time() - told_at < 3600:
                _RUN_SLOTS.wait(timeout=5)
                continue
            active = _runs_active
        if told_at is None and run_id:
            update_run_status(run_id, "pending", progress=0)
        log(f"pipeline: queued — {active} memory run(s) already in progress "
            f"(limit {limit}, setting memory.max_concurrent_runs); this run starts "
            f"when one finishes", "info")
        told_at = time.time()
    if told_at is not None:
        log("pipeline: a slot is free — starting", "info")


def _give_run_slot() -> None:
    global _runs_active
    with _RUN_SLOTS:
        _runs_active -= 1
        _RUN_SLOTS.notify_all()


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def run_memory_pipeline(
    *,
    run_id: str,
    client_id: str = "",
    client_name: str | None = None,
    mode: str = "layered",
    case_name: str = "Volatile Memory",
    dumps_dir: str = "/data/memory_dumps",
    blueprint: dict | None = None,
    from_upload_path: str | None = None,
    timeouts: dict | None = None,
    keep_dump: bool = False,
    cancel_event=None,
) -> None:
    # Resolved timeouts in seconds. Operator override (UI textbox)
    # wins over blueprint.settings, which wins over defaults. Defaults
    # are tuned for a typical 4-8 GB Win10/11 client; bigger dumps or
    # slower hardware benefit from bumping these up.
    _to = dict(timeouts or {})
    bp_settings = (blueprint or {}).get("settings") or {}
    def _t(key: str, default: int) -> int:
        try:
            return int(_to.get(key) or bp_settings.get(key) or default)
        except (TypeError, ValueError):
            return default
    acquire_flow_timeout_s = _t("acquire_flow_timeout_s", 5400)   # 90 min
    plugin_timeout_s       = _t("plugin_timeout_s",       1800)   # 30 min
    yarascan_timeout_s     = _t("yarascan_timeout_s",     3600)   # 60 min default (bumped 2026-06-17)
    # Did the operator explicitly set the yarascan timeout (vs default/
    # blueprint)? If so we respect it but warn when it's too low for the
    # dump size; if not, we silently scale it up to a size-aware floor.
    yarascan_timeout_operator_set = "yarascan_timeout_s" in _to
    """Run a memory-forensics pipeline end-to-end.

    Contract: takes a pre-created workflow ``run_id`` (the route
    handler creates it via ``create_automation_run`` so the operator
    sees the row immediately even while we wait for acquisition).
    Updates the row's status + progress + logs throughout. Never
    raises — terminal failures are mapped to ``status='failed'``
    with the error captured in the log timeline.

    Args:
      run_id: workflow id created upstream.
      client_id: Velociraptor client id (per-host — memory acquisition
        is single-target by design).
      client_name: hostname for the log timeline (falls back to
        Velociraptor's reported name post-acquire if not provided).
      mode: ``"yara"`` | ``"plugin"`` | ``"layered"`` (default).
      case_name: VolWeb case to attach the evidence to. Created if
        missing. Cases are how engagement reports group memory runs.
      dumps_dir: host directory for transient .raw files. Created if
        missing.
      blueprint: optional blueprint dict with overrides
        (``plugin_set``, ``yara_rulesets``, ``compression``,
        ``max_bytes``, etc.).
      cancel_event: the Event a caller registered before work of its own
        (the upload route's ZIP extract). Registering a fresh one here would
        drop a Stop that landed during that work.
    """
    if cancel_event is None:
        cancel_event = register_cancel_event(run_id)
    cancel = cancel_event.is_set  # for compactness in cancel checks

    # Per-phase state that cleanup needs, populated as we go.
    flow_id: str | None = None
    host_path: str | None = None
    evidence_id: int | None = None
    evidence_filename: str | None = None
    # Set True when the yarascan wait times out while the scan is still
    # running — tells cleanup to PRESERVE media/<id>/ so in-flight
    # matches aren't destroyed (2026-06-17 incident).
    yarascan_incomplete: bool = False
    # Why the dump is being kept, "" for not kept — cleanup keeps a different
    # amount for each (see cleanup_after_run's docstring).
    #
    #   "operator"   the operator ticked "keep the memory image", or this run
    #                IS an existing dump the operator is re-analysing. Survives
    #                every outcome: it is a standing instruction, not a guess.
    #   "no_results" set while a plugin extraction is in flight and left set if
    #                it ends without results — a run that got nothing out of the
    #                image is exactly the run whose image you still need.
    dump_preserved: str = "operator" if keep_dump else ""
    # VolWeb tasks this run dispatched, and whether the run ended normally:
    # cleanup on any other ending stops them (see VolWebClient.stop_tasks).
    volweb_task_ids: list = []
    finished: list = []
    client = VolWebClient(
        logger=lambda m, level="info": add_log_to_run(run_id, m, level),
    )

    def log(msg: str, level: str = "info") -> None:
        add_log_to_run(run_id, msg, level)

    # ----------------------------------------------------------------
    # Register a single all-encompassing cleanup callback so Stop
    # triggers cleanup the same way a normal failure path would.
    # ----------------------------------------------------------------
    # Stop runs _cleanup on the HTTP thread while the worker can reach its
    # except and run it too. Serialised, not run-once: the worker's pass sees
    # what the step in flight at Stop time produced after it (a docker cp that
    # lands the .raw after the first pass, a VolWeb evidence id).
    cleanup_lock = threading.Lock()

    def _cleanup() -> None:
        with cleanup_lock:
            _cleanup_locked()

    def _cleanup_locked() -> None:
        if not finished and evidence_id:
            stopped = client.stop_tasks(evidence_id, volweb_task_ids)
            if stopped:
                log(f"cleanup: stopped VolWeb task(s) {', '.join(stopped)} — "
                    f"the run did not finish, so its analysis must not go on", "info")
        cleanup_after_run(
            client_id=client_id,
            flow_id=flow_id,
            host_path=host_path,
            evidence_id=evidence_id,
            evidence_filename=evidence_filename,
            volweb_client=client,
            delete_evidence_row=False,   # operator's report+plugin rows stay
            preserve_evidence_dir=yarascan_incomplete,
            preserve_dump=dump_preserved,
            logger=log,
        )

    register_cleanup(run_id, _cleanup)

    started_at = time.time()
    cumulative = 0
    holds_slot = False

    try:
        # ----------------------------------------------------------------
        # Mode validation (fail loud on typo from the route)
        # ----------------------------------------------------------------
        if mode not in ("yara", "plugin", "layered"):
            raise ValueError(f"invalid mode {mode!r}")
        log(f"pipeline: mode={mode} client={client_id} case={case_name!r}")
        _persist_cleanup_state(run_id, client_id=client_id or None)
        if keep_dump:
            # Persist the instruction, not just the intent: the boot reaper
            # (app.py) and the case purge re-run cleanup from _cleanup_state
            # after a crash, and without this they would delete the very image
            # the operator asked to keep.
            _persist_cleanup_state(run_id, preserve_dump="operator")
            log(
                "pipeline: the memory image will be KEPT after this run "
                "(one copy, in /data/memory_dumps)",
                "info",
            )
        if from_upload_path:
            # Known BEFORE the queue: a run can wait hours for a slot, and a Stop
            # or a restart in that wait must reclaim the uploaded multi-GB image
            # (the upload routes hand it over and never delete it themselves).
            # Written after the keep instruction above, so a crash between the
            # two never leaves a kept image marked for deletion.
            host_path = from_upload_path
            _persist_cleanup_state(run_id, host_path=from_upload_path)
        _take_run_slot(cancel, log, run_id=run_id)
        holds_slot = True
        started_at = time.time()   # "complete in Ns" is the work, not the queue

        # Whether to run the VolWeb yarascan at all. The "Include YARA" checkbox
        # in the UI maps to the analysis mode: plugin = plugins only (NO yara),
        # layered = plugins + yara, yara = yara-focused. The extract phase used
        # to trigger yarascan UNCONDITIONALLY, so a plugin-only run still fired a
        # full 600+-rule scan (operator-reported 2026-07). Gate it on the mode.
        run_yara = mode in ("yara", "layered")
        if not run_yara:
            log("pipeline: yarascan disabled for this run (plugin-only mode)", "info")

        # Whether to run Vol3 plugin extraction at all — the MIRROR of run_yara.
        # A yara-only blueprint ships an EMPTY plugin_set (mode=yara), and the
        # UI maps "no plugins picked" to yara mode. The extract phase used to
        # ALWAYS resolve a plugin set, and _resolve_plugin_set falls back to the
        # 12 CURATED_PLUGINS when the set is empty — so a yara-only run silently
        # ran 12 plugins (operator-reported 2026-07). Gate plugins on the mode:
        # only plugin/layered runs extract plugins; yara mode runs yarascan only.
        run_plugins = mode in ("plugin", "layered")
        if not run_plugins:
            log("pipeline: plugin extraction disabled for this run (yara-only mode)", "info")

        def _extract_phase(evidence_id: int, host_path, cumulative: int):
            """Phase 4 — trigger plugins + yarascan and wait for both.

            A nested closure rather than a module-level function because this
            body reads a dozen locals of the enclosing run (``client``, ``log``,
            ``cancel``, ``blueprint``, the three timeout values, the two mode
            flags); passing them all would be a wider change than the fix. It
            sits with the other run-state closures, ``log`` and ``_cleanup``.

            It exists at all because this code was DUPLICATED — the
            offline-upload path and the acquire path carried byte-identical
            copies. That is precisely how a fix lands in one path and not the
            other, and it nearly happened here: the success/timeout mis-report
            below had to be corrected in two places.

            Returns ``(cumulative, hit_count, yarascan_incomplete)``.
            """
            plugin_error: str | None = None
            _outcome: tuple | None = None
            log("pipeline: extract — " + _extract_phase_label(run_plugins, run_yara), "info")
            client.stage_media_dir(evidence_id)
            plugins_to_run: tuple[str, ...] = ()
            if run_plugins:
                plugins_to_run = _resolve_plugin_set(blueprint, log)
                # Nobody told us which machine this image is from — an image
                # carried in from outside. Ask the image: Windows puts
                # COMPUTERNAME in every process's environment block, so one
                # extra plugin turns "no idea" into the host's own name, taken
                # from the evidence rather than from a file name someone typed.
                if not (client_id or client_name) and _ENVARS not in plugins_to_run:
                    plugins_to_run = plugins_to_run + (_ENVARS,)
                    log("pipeline: host unknown — adding envars to read "
                        "COMPUTERNAME out of the image itself", "info")
            _yara_rulesets, _yara_rules = (None, None)
            if run_yara:
                _yara_rulesets, _yara_rules = _resolve_yara_scan_targets(blueprint, client, log)
            extract_task_id: str | None = None
            if run_plugins:
                extract_task_id = client.trigger_extraction(evidence_id, plugins_to_run)
                volweb_task_ids.append(extract_task_id)
            if run_yara:
                client.trigger_yarascan(evidence_id, rulesets=_yara_rulesets, rules=_yara_rules)
            log("pipeline: extract — " + _extract_queued_label(plugins_to_run, run_plugins, run_yara), "info")

            if run_plugins:
                nonlocal dump_preserved
                ext_started = time.time()
                # Assume the image is still needed until a plugin row proves
                # otherwise. Set BEFORE the wait so it also holds when the wait
                # raises (worker down, symbols missing, operator cancel) —
                # every one of those is a run the operator will want to retry
                # against this dump rather than re-acquire.
                #
                # Never downgrade an operator keep to an automatic one: the
                # operator's instruction stands whatever the extraction did.
                if dump_preserved != "operator":
                    dump_preserved = "no_results"
                # A SYMBOL FAILURE IS NOT THE END OF THE RUN. Volatility needs
                # the kernel's ISF to construct ANY windows plugin, and
                # Microsoft ships new builds constantly, so an image whose
                # symbols we cannot resolve today is routine rather than
                # exceptional. It used to raise straight out of this phase,
                # which skipped the yarascan below — and yarascan is a raw byte
                # scan that needs no symbols at all. A layered run therefore
                # threw away results it already had, because of a failure that
                # could not affect them.
                try:
                    plugin_map, plugins_done = client.wait_for_plugin_results(
                        evidence_id,
                        plugins_to_run,
                        task_id=extract_task_id,
                        timeout_s=plugin_timeout_s,
                        cancel_check=cancel,
                        on_progress=lambda done, total: _bump(
                            run_id,
                            cumulative + int(_PHASE_WEIGHTS["extract"] * (done / max(total, 1))),
                        ),
                    )
                except VolWebError as _pe:
                    plugin_map, plugins_done, plugin_error = {}, True, str(_pe)
                    log(
                        f"pipeline: extract — no plugin could run ({_pe}). "
                        + ("Continuing to the yarascan, which needs no symbols."
                           if run_yara else
                           "Nothing else in this run can produce results."),
                        "warning",
                    )
                # Results landed and the wait reached a real terminal state:
                # the image has done its job and cleanup reclaims it as always
                # — unless the operator asked to keep it, which outranks this.
                if dump_preserved != "operator":
                    dump_preserved = "" if (plugins_done and plugin_map) else "no_results"
                cumulative += _PHASE_WEIGHTS["extract"]
                # Report what actually happened. This line used to be an
                # unconditional "plugins complete … " at SUCCESS level, so a
                # 30-minute timeout that extracted nothing read as a completed
                # phase — the single most misleading line in the whole log.
                # Reported AFTER the yarascan: the level depends on whether
                # anything at all came out of this run, and at this point the
                # yarascan has not been waited on yet. Logging "error" here
                # auto-fails the run (error_count), which is wrong when the
                # yarascan is about to return hits.
                _outcome = (len(plugin_map), len(plugins_to_run),
                            int(time.time() - ext_started), plugins_done)
                if cancel():
                    raise RuntimeError("cancelled after plugin extract")
            else:
                cumulative += _PHASE_WEIGHTS["extract"]   # credit the skipped phase so progress completes
                _bump(run_id, cumulative, "extract: plugins skipped (yara-only mode)")

            if run_yara:
                yara_started = time.time()
                _eff_yara_to = _effective_yarascan_timeout(
                    yarascan_timeout_s, host_path, yarascan_timeout_operator_set, log,
                )
                hit_count, _yara_done = client.wait_for_yarascan(
                    evidence_id,
                    timeout_s=_eff_yara_to,
                    cancel_check=cancel,
                )
                yarascan_incomplete = not _yara_done
                cumulative += _PHASE_WEIGHTS["yarascan"]
                log(
                    f"pipeline: yarascan — complete in {int(time.time() - yara_started)}s  hits={hit_count}",
                    "success",
                )
                _bump(run_id, cumulative, f"extract: ready (yara hits={hit_count})")
            else:
                hit_count = 0
                yarascan_incomplete = False
                cumulative += _PHASE_WEIGHTS["yarascan"]   # credit the skipped phase so progress completes
                _bump(run_id, cumulative, "extract: ready (yarascan skipped — plugin-only mode)")

            if _outcome is not None:
                msg, level = _extract_outcome_line(
                    *_outcome, plugin_timeout_s, yara_hits=hit_count,
                )
                log(msg, level)
            if plugin_error and hit_count:
                log(
                    f"pipeline: this run has YARA results but no plugin output — "
                    f"the image's kernel symbols could not be resolved. "
                    f"{hit_count} hit(s) still reached the case.",
                    "warning",
                )

            if cancel():
                raise RuntimeError("cancelled after yarascan")
            return cumulative, hit_count, yarascan_incomplete

        # ----------------------------------------------------------------
        # Phase 1 — Preflight
        # ----------------------------------------------------------------
        # ----------------------------------------------------------------
        # How the image ARRIVES is the only thing that differs: an upload is
        # already on the volume; an acquisition fetches it from the endpoint.
        # Everything after — into raw_memory/, registered with VolWeb where it
        # actually is, extracted — is ONE path for both. It used to be two
        # copies of it, and the acquisition's copy still registered the old
        # top-level name after the image had moved: every acquisition failed.
        # ----------------------------------------------------------------
        if from_upload_path:
            if not os.path.isfile(from_upload_path):
                raise RuntimeError(f"upload file missing: {from_upload_path}")
            image_path, source = from_upload_path, "upload"
            original_name = os.path.basename(from_upload_path)
            flow_id = None   # no Velociraptor flow when uploaded offline
            log(f"pipeline: offline-upload — using {image_path} "
                f"({os.path.getsize(image_path) // 1024 // 1024} MB)", "info")
            cumulative += _PHASE_WEIGHTS["preflight"] + _PHASE_WEIGHTS["acquire"]
            _bump(run_id, cumulative, "offline-upload: bypassed acquire")
            if cancel():
                raise RuntimeError("cancelled before upload")
        else:
            cumulative += _PHASE_WEIGHTS["preflight"]
            _bump(run_id, cumulative, "preflight: disk + client checks")
            mem_estimate = _estimate_client_memory_bytes(client_id)
            _disk_preflight(run_id, dumps_dir, mem_estimate, _capture_cap(blueprint))
            if cancel():
                raise RuntimeError("cancelled during preflight")

            # ------------------------------------------------------------
            # Phase 2 — Acquire
            # ------------------------------------------------------------
            log("pipeline: acquire — dispatching Windows.Memory.Acquisition", "info")
            overrides: dict[str, Any] = {}
            if blueprint:
                # Stored values go into the acquisition VQL (Compression='...'): a
                # row saved before blueprint validation can hold anything, so read
                # them as clamped whole numbers / a plain word; an unusable number
                # leaves the acquire's own default.
                from services.vql_safety import stored_number, stored_word
                bp_settings = (blueprint.get("settings") or {})
                for k in ("max_bytes", "cpu_limit"):
                    if bp_settings.get(k) is not None:
                        n = stored_number(bp_settings, k, None)
                        if n is not None:
                            overrides[k] = n
                if bp_settings.get("compression") is not None:
                    overrides["compression"] = stored_word(bp_settings, "compression", "None")
            if _to.get("cpu_limit"):
                overrides["cpu_limit"] = int(_to["cpu_limit"])   # the run's own value wins
            def _on_dispatched(fid: str, dst: str) -> None:
                # Known the moment the flow is dispatched, not after the up-to-
                # 90-minute acquire: a restart in that window left the boot
                # reaper nothing to DeleteFlow and no partial .raw to remove,
                # and a Stop during the extract cleaned up with both None.
                nonlocal flow_id, host_path
                flow_id, host_path = fid, dst
                _persist_cleanup_state(run_id, flow_id=fid, host_path=dst)

            acq = acquire_memory_dump(
                client_id,
                on_dispatched=_on_dispatched,
                dumps_dir=dumps_dir,
                logger=lambda m, level="info": add_log_to_run(run_id, m, level),
                run_id=run_id,
                cancel_check=cancel,
                flow_timeout=acquire_flow_timeout_s,
                poll_max_min=max(5, acquire_flow_timeout_s // 60),
                **overrides,
            )
            flow_id = acq["flow_id"]
            image_path, source = acq["host_path"], "velociraptor"
            # The host the operator picked in Velociraptor names the image —
            # and the run: started without a hostname (the page's client lookup
            # can come back empty), it read "Memory (plugin) — C.002c28886e7feff2".
            if not client_name and acq.get("hostname"):
                client_name = acq["hostname"]
                try:
                    from services.workflow_service import rename_run
                    mutate_run_details(run_id, lambda d, _h=client_name: d.__setitem__("client_name", _h))
                    rename_run(run_id, f"Memory ({mode}) — {client_name}")
                except Exception as _e:                 # noqa: BLE001 — a label, never a failure
                    log(f"pipeline: could not name the run after the host ({_e})", "warning")
            original_name = f"{client_name or 'host'}-{flow_id}.raw"
            _persist_cleanup_state(run_id, flow_id=flow_id, host_path=image_path)
            cumulative += _PHASE_WEIGHTS["acquire"]
            _bump(run_id, cumulative,
                  f"acquire: complete — {acq['size_bytes'] // 1024 // 1024} MB from {client_name or client_id}")
            if cancel():
                raise RuntimeError("cancelled after acquire")

        # ---- one path from here, whichever way the image arrived --------
        from . import raw_store
        host_path, _dup = raw_store.adopt(
            image_path, source=source, original_name=original_name,
            origin={"client_name": client_name, "client_id": client_id,
                    "run_id": run_id, "flow_id": flow_id},
            dumps_dir=dumps_dir, log=log)
        if _dup and not dump_preserved:
            # someone else's kept image now — never deleted by this run
            dump_preserved = "operator"
            _persist_cleanup_state(run_id, preserve_dump="operator")
        _persist_cleanup_state(run_id, host_path=host_path)

        # Phase 3 — Register with VolWeb. /data/memory_dumps IS VolWeb's
        # media/staging (one volume, two names): a file on it needs a DB row,
        # not a multi-GB HTTP round-trip landing a second copy. Only an image
        # off the volume (no shared volume configured) is uploaded.
        case_id = client.ensure_case(case_name)
        _staging_rel = _staging_relative_path(host_path, dumps_dir)
        if _staging_rel:
            log("pipeline: register — the image is already on VolWeb's volume "
                "(no upload, no second copy)", "info")
            evidence_id = client.register_existing_file(
                _staging_rel, case_id=case_id, os_name="windows",
            )
            evidence_filename = _staging_rel
        else:
            log(f"pipeline: upload — chunked to VolWeb case={case_name!r}", "info")
            evidence_id = client.upload_evidence(
                host_path,
                case_id=case_id,
                os_name="windows",
                cancel_check=cancel,
                progress_cb=lambda sent, total, mbps: add_log_to_run(
                    run_id,
                    f"upload: {sent//1024//1024}/{total//1024//1024} MB  ({mbps:.1f} MB/s)",
                    "info",
                ),
            )
            evidence_filename = client.get_evidence(evidence_id).get("name")
        _persist_cleanup_state(run_id, evidence_id=evidence_id, evidence_filename=evidence_filename)
        cumulative += _PHASE_WEIGHTS["upload"]
        _bump(run_id, cumulative, f"upload: evidence_id={evidence_id}")
        if cancel():
            raise RuntimeError("cancelled after upload")

        # Phase 4 — Extraction (plugins + yarascan)
        cumulative, hit_count, yarascan_incomplete = _extract_phase(
            evidence_id, host_path, cumulative,
        )

        # ----------------------------------------------------------------
        # Keep whatever symbols this image taught us. Vol3 writes downloaded
        # ISFs into its own package directory, which does not survive a
        # container recreate — so without this the box re-downloads the same
        # kernel every time, and an air-gapped one never accumulates anything.
        # ----------------------------------------------------------------
        try:
            _n = client.harvest_symbols()
            if _n > 0:
                log(f"symbols: library now holds {_n} file(s) — kept on the "
                    f"volume, so this kernel needs no download next time", "info")
            else:
                # NEVER SILENT. The first version only spoke when it succeeded,
                # so a permission failure — the stock fresh-install state, where
                # the directory is root-owned — looked exactly like a run that
                # had nothing to keep. The library simply never grew and no log
                # line anywhere said why.
                log("symbols: nothing was kept from this run — the library is "
                    "empty. If this repeats, check that "
                    "/home/app/web/media/symbols is writable by `app` inside "
                    "the VolWeb worker.", "warning")
        except Exception as _se:                        # noqa: BLE001
            log(f"symbols: could not keep this run's symbols ({_se})", "warning")

        # ----------------------------------------------------------------
        # Who is this? — only when nothing else could tell us.
        # ----------------------------------------------------------------
        if not (client_id or client_name) and evidence_id:
            _found = _hostname_from_image(client, evidence_id, log)
            if _found:
                client_name = _found
                mutate_run_details(
                    run_id, lambda d, _h=_found: d.__setitem__("client_name", _h))
                log(f"pipeline: host read out of the image itself — {_found}", "success")
            else:
                # Left unnamed on purpose. A guess from the file name was tried
                # and removed: it put a label somebody typed where a hostname
                # belongs, and merged nothing.
                log("pipeline: the image does not name its host (no COMPUTERNAME "
                    "in envars) — these findings stay on their own asset instead "
                    "of merging with an endpoint's other evidence.",
                    "warning")

        # ----------------------------------------------------------------
        # Phase 5 — Report (extraction-only). Memory is a COLLECTOR: the LLM
        # analysis + reporting now happen at Case Analysis (fusion). We emit a
        # minimal extraction-only report for the workflow's own download; the
        # fused case is the reporting surface.
        # ----------------------------------------------------------------
        report_md = _build_extraction_only_report(
            evidence_id=evidence_id,
            client=client,
            mode=mode,
            case_name=case_name,
            client_name=client_name,
        )
        cumulative += _PHASE_WEIGHTS["analyze"]
        _bump(run_id, cumulative, f"report: extraction-only ({len(report_md):,} chars)")

        # ----------------------------------------------------------------
        # Persist report into the workflow row's details so the route
        # layer can serve it from /download. Mirrors agentic's pattern.
        # ----------------------------------------------------------------
        update_run_status(
            run_id, "running",
            progress=cumulative,
            details={
                "report_md": report_md,
                "report_warnings": [],
                "mode": mode,
                "evidence_id": evidence_id,
                "evidence_filename": evidence_filename,
                "flow_id": flow_id,
                "host_path": host_path,
                "client_id": client_id,
                "client_name": client_name,
                "case_name": case_name,
            },
        )

        # ----------------------------------------------------------------
        # Snapshot the fusion payload (plugins + yara hits) to a sidecar
        # BEFORE cleanup. Cleanup purges the VolWeb evidence dir, which holds
        # the yarascan RESULTS FILE — so a lazy re-fetch at fuse time 404s and
        # every yara hit vanishes from the graph. See _persist_fusion_payload.
        # ----------------------------------------------------------------
        try:
            _persist_fusion_payload(run_id, client, evidence_id, log)
        except Exception as _pe:  # noqa: BLE001 — never block completion on the snapshot
            log(
                f"persist: fusion-payload snapshot failed ({_pe}) — fusion will fall "
                "back to a live VolWeb fetch (yara may be lost after cleanup)",
                "warning",
            )

        # ----------------------------------------------------------------
        # Phase 6 — Cleanup (post-success: keep DB rows, remove .raw files)
        # ----------------------------------------------------------------
        log("pipeline: cleanup — purging .raw files on host + VolWeb + Velociraptor", "info")
        finished.append(True)
        _cleanup()
        cumulative += _PHASE_WEIGHTS["cleanup"]

        elapsed = time.time() - started_at
        update_run_status(run_id, "completed", progress=100)
        add_log_to_run(
            run_id,
            f"pipeline: complete in {elapsed:.0f}s  mode={mode}  evidence={evidence_id}",
            "success",
        )

    except Exception as exc:  # noqa: BLE001 — final boundary
        # Trace goes to backend stderr; the operator sees a single
        # clean error line in the workflow log.
        traceback.print_exc()
        err_msg = str(exc) or exc.__class__.__name__
        add_log_to_run(run_id, f"pipeline: failed — {err_msg}", "error")
        # Cleanup runs whether or not the failure was during a phase that
        # produced disk artefacts; cleanup_after_run is safe with all
        # arguments None.
        try:
            _cleanup()
        except Exception as cleanup_err:
            add_log_to_run(
                run_id, f"pipeline: cleanup-after-failure error: {cleanup_err}", "warning"
            )
        update_run_status(run_id, "failed", progress=0, error=err_msg)
    finally:
        if holds_slot:
            _give_run_slot()
        release_disk(run_id)
        unregister_cancel(run_id)


__all__ = ["run_memory_pipeline"]
