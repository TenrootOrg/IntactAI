"""
AWS Log Collection Module — SCAFFOLD

In this scaffold, every per-source collector returns hand-curated fixture
data from `fake_data/*.json`. The function signatures, return shapes,
LOG_SOURCES dict, and the `collect_aws_logs()` orchestration are the same
shape as `services.azure.collectors` so the upstream pipeline doesn't
know it's looking at fake data.

When real tool integrations are wired in (boto3 / etc.), each
`_collect_<source>_fake()` function becomes a thin caller of the real API
— that's the only edit needed; pipeline, sigma_runner, reports, and the
routes don't change.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from services.workflow_service import add_log_to_run, is_cancelled

from . import boto_client
from .boto_client import AwsFatal

_FAKE_DATA_DIR = Path(__file__).parent / "fake_data"

# Opt-in, and OFF by default. The bundled fixtures are deliberately
# attack-shaped — a Tor exit node, an IAM backdoor, a GuardDuty
# "UnauthorizedAccess:IAMUser/MaliciousIPCaller" at severity 8.5 — engineered to
# fire SIGMA rules so the pipeline has something to chew on in development.
#
# They used to load whenever a live collector returned nothing, which is exactly
# what a CLEAN ACCOUNT looks like. A real, fully-credentialed scan of a tenant
# with no findings therefore produced invented critical findings, and the
# persisted run said mode=online with no marker distinguishing them. Those
# records reach the Case graph as `ioc:ip` nodes, which are GLOBAL, so a
# fictional IP could then correlate against real endpoint evidence.
#
# Azure already fails closed in the same situation (see routes/azure_routes.py:
# missing credentials fail the run). This brings AWS into line.
_DEMO_FIXTURES_ENV = "INTACT_AWS_DEMO_FIXTURES"

# Stamped on every fixture record and carried through findings, the persisted
# run and the export, so "is this real?" is answerable from the data instead of
# from a log line the operator has to have been watching.
SYNTHETIC_KEY = "_synthetic"


def demo_fixtures_enabled() -> bool:
    """True only when an operator explicitly asked for demo data."""
    return os.environ.get(_DEMO_FIXTURES_ENV, "").strip().lower() in ("1", "true", "yes", "on")


# =============================================================================
# LOG_SOURCES — provider-agnostic source registry
# =============================================================================
#
# Mirrors `services.azure.collectors.LOG_SOURCES`. Each source is one
# logical query a real collector would make (e.g. "CloudTrail filtered to
# console logins"). `sigma_prefix` is what gets written into each record's
# `EventSource` field at normalisation time so SIGMA rules can target by
# vendor.

LOG_SOURCES: Dict[str, Dict[str, Any]] = {
    # Tier 1: AWS-native detections (low volume, high value)
    'guardduty_findings': {
        'name': 'GuardDuty Findings',
        'sigma_prefix': 'AWS.GuardDuty',
        'tier': 1,
        'fixture': 'fake_guardduty_findings.json',
    },
    'accessanalyzer_findings': {
        'name': 'IAM Access Analyzer Findings',
        'sigma_prefix': 'AWS.AccessAnalyzer',
        'tier': 1,
        'fixture': 'fake_accessanalyzer_findings.json',
    },
    # Tier 2: CloudTrail event slices (targeted)
    'cloudtrail_console': {
        'name': 'CloudTrail — Console Login Events',
        'sigma_prefix': 'AWS.CloudTrail',
        'tier': 2,
        'fixture': 'fake_cloudtrail_console.json',
    },
    'cloudtrail_iam': {
        'name': 'CloudTrail — IAM Events',
        'sigma_prefix': 'AWS.CloudTrail',
        'tier': 2,
        'fixture': 'fake_cloudtrail_iam.json',
    },
    # Tier 3: CloudTrail full multi-region (high volume)
    'cloudtrail_full': {
        'name': 'CloudTrail — All Events',
        'sigma_prefix': 'AWS.CloudTrail',
        'tier': 3,
        'fixture': 'fake_cloudtrail_full.json',
    },
    # Data events (S3 objects, Lambda invokes) from the trail's own bucket -- LookupEvents
    # never returns them. Full mode only; nothing when no trail records data events.
    'cloudtrail_data': {
        'name': 'CloudTrail — Data Events (trail bucket)',
        'sigma_prefix': 'AWS.CloudTrail',
        'tier': 3,
        'fixture': None,
    },
    # VPC flow logs, DNS query logs, EKS audit logs -- from wherever the account sends
    # them (netlogs_runner). Full mode only; nothing when none is switched on.
    'network_logs': {
        'name': 'Network + Kubernetes Logs (flow, DNS, EKS audit)',
        'sigma_prefix': 'AWS.Network',
        'tier': 3,
        'fixture': None,
    },
    # Tier 4: State / posture snapshots (no event timeline)
    'iam_principals': {
        'name': 'IAM Principals + Keys (CloudFox-equivalent)',
        'sigma_prefix': 'AWS.IAM',
        'tier': 4,
        'fixture': 'fake_iam_principals.json',
    },
    # What the internet can reach right now: EC2 security groups, Lightsail ports,
    # public RDS, public S3 (exposure_runner). State, not events -- outlives CloudTrail's 90 days.
    'exposure': {
        'name': 'Internet Exposure (network, storage, images, functions, clusters)',
        'sigma_prefix': 'AWS.Exposure',
        'tier': 4,
        'fixture': None,
    },
}


# =============================================================================
# Fixture loader (the stub backend for every source in this scaffold)
# =============================================================================


def _load_fixture(filename: str) -> List[Dict]:
    """Load a fixture JSON file shipped under `fake_data/`. Returns a list
    of records. The fixture format is just a JSON array of objects."""
    path = _FAKE_DATA_DIR / filename
    if not path.exists():
        return []
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and 'records' in data:
            return data['records']
        return []
    except Exception:
        return []


def _answered_empty(cfg, log, what):
    """The source answered and had nothing -- a correct result for a clean account,
    not a problem. It used to fall through to the demo-fixture fallback and log a
    WARNING ("no live data and demo fixtures are off ...") for every empty source,
    so a clean scan showed several warnings that meant nothing (2026-10-26)."""
    log(f"[AWS] {cfg['name']}: {what} — nothing to analyse from this source", "info")
    return []


def _stub_collect(
    source: str,
    log: Callable[[str, str], None],
    aws_config: Optional[Dict[str, Any]] = None,
    regions: Optional[List[str]] = None,
    resource_arn: Optional[str] = None,
    target_principal_arns: Optional[List[str]] = None,
    time_filter: Optional[Dict[str, Any]] = None,
    is_cancelled_func: Optional[Callable[[], bool]] = None,
    freshness_window_days: Optional[float] = None,
    max_events_per_region: Optional[int] = None,
    cloudtrail_mode: str = 'full',
) -> List[Dict]:
    """Collect records for one source. If a real runner exists for this
    source AND `aws_config` is provided, run it; on empty/failure fall
    back to the bundled fixture so the rest of the pipeline still has
    shape-correct data to work on.

    The fallback is intentional: it keeps the dev/demo flow (no AWS creds)
    working and gives us a deterministic "what does a clean run look like"
    baseline that doesn't depend on a customer's account."""
    cfg = LOG_SOURCES.get(source)
    if not cfg:
        # A requested source we do not know how to collect is a promise this
        # run cannot keep — error level so it lands in the collection status
        # instead of scrolling past as a warning.
        log(f"[AWS] Unknown source requested and NOT collected: {source}", "error")
        return []
    sigma_prefix = cfg.get('sigma_prefix', 'AWS')

    # --- Real-runner path (CloudTrail via boto3 LookupEvents) ---------
    # Same runner serves all three cloudtrail_* sources; the mode flag
    # selects which event-name slice we ask AWS for.
    if source in ('cloudtrail_console', 'cloudtrail_iam', 'cloudtrail_full') and aws_config:
        try:
            from . import cloudtrail_runner
            avail = cloudtrail_runner.is_available(aws_config)
            if avail.get('available'):
                ct_mode = {
                    'cloudtrail_console': 'console_only',
                    'cloudtrail_iam':     'iam_only',
                    # light = every change (no reads); full = every change + the rule reads
                    'cloudtrail_full':    'full' if cloudtrail_mode == 'full' else 'writes',
                }[source]
                ct_kwargs = dict(
                    mode=ct_mode,
                    regions=regions,
                    time_filter=time_filter,
                    target_principal_arns=target_principal_arns,
                    log_func=log,
                    is_cancelled_func=is_cancelled_func,
                )
                if max_events_per_region is not None:
                    ct_kwargs['max_events_per_region'] = int(max_events_per_region)
                records = cloudtrail_runner.collect_cloudtrail(aws_config, **ct_kwargs)
                if records:
                    for r in records:
                        r.setdefault('_source', source)
                        r.setdefault('EventSource', sigma_prefix)
                    log(f"[AWS] {cfg['name']}: {len(records)} live events (CloudTrail)", "info")
                    return records
                if not demo_fixtures_enabled():
                    return _answered_empty(cfg, log, "no events in the time window")
                log(f"[AWS] {cfg['name']}: 0 live events in window — demo mode, using the fixture", "info")
            else:
                log(f"[AWS] {cfg['name']}: CloudTrail runner unavailable ({avail.get('message')}) — using fixture", "warning")
        except AwsFatal:
            # Bad credentials / no route: re-raised so collect_aws_logs keeps
            # the partial records and marks the source failed. Swallowing it
            # here would silently substitute (or, with demo data off, report
            # zero) for an account we were locked out of.
            raise
        except Exception as e:
            log(f"[AWS] {cfg['name']}: CloudTrail call raised {e!r} — using fixture", "error")

    # --- Real-runner path (GuardDuty findings via boto3) --------------
    if source == 'guardduty_findings' and aws_config:
        try:
            from . import guardduty_runner
            avail = guardduty_runner.is_available(aws_config)
            if avail.get('available'):
                records = guardduty_runner.collect_guardduty(
                    aws_config,
                    regions=regions,
                    log_func=log,
                    is_cancelled_func=is_cancelled_func,
                )
                if records:
                    for r in records:
                        r.setdefault('_source', source)
                        r.setdefault('EventSource', sigma_prefix)
                    log(f"[AWS] {cfg['name']}: {len(records)} live findings (GuardDuty)", "info")
                    return records
                if not demo_fixtures_enabled():
                    return _answered_empty(cfg, log, "no active GuardDuty findings")
                log(f"[AWS] {cfg['name']}: GuardDuty has 0 active findings or no detectors — demo mode, using the fixture", "info")
            else:
                log(f"[AWS] {cfg['name']}: GuardDuty runner unavailable ({avail.get('message')}) — using fixture", "warning")
        except AwsFatal:
            # Bad credentials / no route: re-raised so collect_aws_logs keeps
            # the partial records and marks the source failed. Swallowing it
            # here would silently substitute (or, with demo data off, report
            # zero) for an account we were locked out of.
            raise
        except Exception as e:
            log(f"[AWS] {cfg['name']}: GuardDuty call raised {e!r} — using fixture", "error")

    # --- Real-runner path (Access Analyzer via boto3) -----------------
    if source == 'accessanalyzer_findings' and aws_config:
        try:
            from . import accessanalyzer_runner
            avail = accessanalyzer_runner.is_available(aws_config)
            if avail.get('available'):
                records = accessanalyzer_runner.collect_accessanalyzer(
                    aws_config,
                    regions=regions,
                    log_func=log,
                    is_cancelled_func=is_cancelled_func,
                )
                if records:
                    for r in records:
                        r.setdefault('_source', source)
                        r.setdefault('EventSource', sigma_prefix)
                    log(f"[AWS] {cfg['name']}: {len(records)} live findings (Access Analyzer)", "info")
                    return records
                if not demo_fixtures_enabled():
                    return _answered_empty(cfg, log, "no Access Analyzer findings")
                log(f"[AWS] {cfg['name']}: 0 Access Analyzer findings or no analyzer configured — demo mode, using the fixture", "info")
            else:
                log(f"[AWS] {cfg['name']}: Access Analyzer runner unavailable ({avail.get('message')}) — using fixture", "warning")
        except AwsFatal:
            # Bad credentials / no route: re-raised so collect_aws_logs keeps
            # the partial records and marks the source failed. Swallowing it
            # here would silently substitute (or, with demo data off, report
            # zero) for an account we were locked out of.
            raise
        except Exception as e:
            log(f"[AWS] {cfg['name']}: Access Analyzer call raised {e!r} — using fixture", "error")

    # --- Real-runner path (data events from the trail bucket, read-only) --
    if source == 'cloudtrail_data' and aws_config:
        try:
            from . import logbucket_runner
            return logbucket_runner.collect_trail_data_events(
                aws_config, regions=regions, time_filter=time_filter, log_func=log,
                is_cancelled_func=is_cancelled_func)
        except AwsFatal:
            raise
        except Exception as e:
            log(f"[AWS] {cfg['name']}: raised {e!r}", "error")
        return []

    # --- Real-runner path (network + Kubernetes logs, read-only) ---------
    if source == 'network_logs' and aws_config:
        try:
            from . import netlogs_runner
            return netlogs_runner.collect_network_logs(
                aws_config, regions=regions, time_filter=time_filter, log_func=log,
                is_cancelled_func=is_cancelled_func)
        except AwsFatal:
            raise
        except Exception as e:
            log(f"[AWS] {cfg['name']}: raised {e!r}", "error")
        return []

    # --- Real-runner path (internet exposure, read-only) ----------------
    if source == 'exposure' and aws_config:
        try:
            from . import exposure_runner
            avail = exposure_runner.is_available(aws_config)
            if avail.get('available'):
                records = exposure_runner.collect_exposure(aws_config, regions=regions, log_func=log,
                                                          is_cancelled_func=is_cancelled_func)
                for r in records:
                    r.setdefault('_source', source)
                    r.setdefault('EventSource', sigma_prefix)
                if records:
                    log(f"[AWS] {cfg['name']}: {len(records)} internet-facing resource(s)", "info")
                    return records
                return _answered_empty(cfg, log, "nothing reachable from the internet")
            log(f"[AWS] {cfg['name']}: unavailable ({avail.get('message')})", "warning")
        except AwsFatal:
            raise
        except Exception as e:
            log(f"[AWS] {cfg['name']}: exposure check raised {e!r}", "error")
        return []

    # --- Real-runner path (IAM principals — CloudFox-equivalent) ------
    if source == 'iam_principals' and aws_config:
        try:
            from . import iam_runner
            avail = iam_runner.is_available(aws_config)
            if avail.get('available'):
                records = iam_runner.collect_iam_principals(
                    aws_config,
                    freshness_window_days=freshness_window_days,
                    target_principal_arns=target_principal_arns,
                    log_func=log,
                    is_cancelled_func=is_cancelled_func,
                )
                if records:
                    for r in records:
                        r.setdefault('_source', source)
                        r.setdefault('EventSource', sigma_prefix)
                    log(f"[AWS] {cfg['name']}: {len(records)} live principals (boto3)", "info")
                    return records
                if not demo_fixtures_enabled():
                    return _answered_empty(cfg, log, "no IAM users (an SSO-only account has none)")
                log(f"[AWS] {cfg['name']}: boto3 enumeration returned no principals — demo mode, using the fixture", "info")
            else:
                log(f"[AWS] {cfg['name']}: iam_runner unavailable ({avail.get('message')}) — using fixture", "warning")
        except AwsFatal:
            # Bad credentials / no route: re-raised so collect_aws_logs keeps
            # the partial records and marks the source failed. Swallowing it
            # here would silently substitute (or, with demo data off, report
            # zero) for an account we were locked out of.
            raise
        except Exception as e:
            log(f"[AWS] {cfg['name']}: iam_runner call raised {e!r} — using fixture", "error")

    # --- Fixture fallback (opt-in only) --------------------------------
    # Reached when the live runner was unavailable, raised, or returned
    # nothing. Only the first two are problems; the third — an empty result —
    # is a legitimate answer that a clean account gives, and inventing
    # findings for it is the worst case this guard exists to stop.
    fixture = cfg.get('fixture')
    if not fixture:
        return []
    if not demo_fixtures_enabled():
        log(f"[AWS] {cfg['name']}: no live data and demo fixtures are off — "
            f"reporting zero records. This is the correct result for a clean "
            f"account; if the source should have returned data, check the "
            f"credentials and the reason logged above. Set "
            f"{_DEMO_FIXTURES_ENV}=1 to run with bundled demo data instead.",
            "warning")
        return []
    records = _load_fixture(fixture)
    for r in records:
        # Belt-and-suspenders: ensure the shape the SIGMA runner / analyzer
        # expects. Real collectors will do the same.
        r.setdefault('_source', source)
        r.setdefault('EventSource', sigma_prefix)
        r[SYNTHETIC_KEY] = True
    log(f"[AWS] {cfg['name']}: {len(records)} SYNTHETIC records from fixture "
        f"{fixture} — demo data, NOT from this account.", "warning")
    return records


# =============================================================================
# Main entry point — collect_aws_logs
# =============================================================================


def collect_aws_logs(
    run_id: str,
    aws_config: Dict[str, Any],
    sources: List[str],
    *,
    time_filter: Optional[str] = None,
    regions: Optional[List[str]] = None,
    target_principals: Optional[List[str]] = None,
    scope_mode: str = 'targeted',
    cloudtrail_mode: str = 'light',
    freshness_window_days: Optional[float] = None,
    max_events_per_region: Optional[int] = None,
    log_func: Optional[Callable[[str, str], None]] = None,
) -> Tuple[Dict[str, List[Dict]], Dict[str, Any]]:
    """Collect AWS logs for the requested `sources`.

    Returns `(data, status)`:
      - data: dict keyed by `sigma_prefix` (e.g. `AWS.CloudTrail`) → records.
      - status: {'errors', 'sources_attempted', 'sources_with_data',
                 'sources_failed'} — the same second return value
        `services.azure.collectors.collect_azure_logs` has always had, and
        whose absence here was the whole problem: every per-source failure
        existed only as a line in the run log, so the run itself reported
        `collection: complete` no matter how much of the account it had been
        refused. An operator reading the result could not tell a clean
        account from a locked-out one.

    `errors` is fed by the runners' own error-level log lines — `log_func` is
    already the single channel all four of them report through, so this needs
    no new parameter on any runner signature.
    """
    status: Dict[str, Any] = {
        'errors': [],
        'sources_attempted': [],
        'sources_with_data': [],
        'sources_failed': [],
    }

    def log(msg: str, level: str = "info") -> None:
        if level == "error":
            status['errors'].append(msg)
        if log_func:
            log_func(msg, level)
        if run_id:
            add_log_to_run(run_id, msg, level)

    regions = boto_client.keep_enabled(aws_config, list(regions or boto_client.default_regions(aws_config)), log)
    log(f"[AWS] Collection start — sources={sources}, regions={regions or ['(default)']}, "
        f"scope_mode={scope_mode}, cloudtrail_mode={cloudtrail_mode}, "
        f"max_events_per_region={max_events_per_region or 'default'}", "info")
    if target_principals:
        log(f"[AWS] Targeted principals: {target_principals}", "info")

    # cloudtrail_mode = 'light' downgrades cloudtrail_full to its filtered
    # siblings, matching how the Azure UAL light/full toggle works. This
    # keeps run times sane on real accounts later.
    # CloudTrail is collected ONCE, whatever slices a blueprint names: every change
    # (ReadOnly=false) in both modes; Full also reads the few read calls the rules use.
    # Light used to mean "console sign-ins + ~20 IAM event names", so a port opened to the
    # internet, a public snapshot or a disabled detector never reached a rule in Quick
    # Triage (2026-10-26). Console sign-ins and IAM changes are writes -- still in.
    effective_sources = list(sources)
    ct = [s for s in effective_sources if s in ('cloudtrail_console', 'cloudtrail_iam', 'cloudtrail_full')]
    if ct:
        first = effective_sources.index(ct[0])
        effective_sources = [s for s in effective_sources if s not in ct]
        effective_sources.insert(first, 'cloudtrail_full')
        if cloudtrail_mode == 'full' and 'cloudtrail_data' not in effective_sources:
            effective_sources.insert(first + 1, 'cloudtrail_data')
        if cloudtrail_mode == 'full' and 'network_logs' not in effective_sources:
            effective_sources.insert(first + 2, 'network_logs')

    # If we have a single target principal, keep its ARN for scan-time
    # scoping (Mode 1 in the data-eval doc). Currently unused by the
    # remaining collectors but preserved for per-resource scoping hooks.
    resource_arn = None
    if target_principals and len(target_principals) == 1:
        tp = target_principals[0]
        if isinstance(tp, str) and tp.startswith("arn:aws:"):
            resource_arn = tp

    # All target ARNs go to iam_runner so it can do GetUser per-ARN instead
    # of enumerating the entire account.
    target_principal_arns = [
        p for p in (target_principals or [])
        if isinstance(p, str) and p.startswith("arn:aws:")
    ] or None

    def _is_cancelled_for_runner() -> bool:
        return is_cancelled(run_id)

    results: Dict[str, List[Dict]] = {}
    for source in effective_sources:
        if is_cancelled(run_id):
            log("[AWS] Collection cancelled", "warning")
            break
        status['sources_attempted'].append(source)
        try:
            records = _stub_collect(
                source, log,
                aws_config=aws_config,
                regions=regions,
                resource_arn=resource_arn,
                target_principal_arns=target_principal_arns,
                time_filter=time_filter if isinstance(time_filter, dict) else None,
                is_cancelled_func=_is_cancelled_for_runner,
                freshness_window_days=freshness_window_days,
                max_events_per_region=max_events_per_region,
                cloudtrail_mode=cloudtrail_mode,
            )
        except AwsFatal as fatal:
            # A fatal runner error carries the records it had already read.
            # Source five blowing up must not cost us sources one to four,
            # nor this source's own partial haul.
            records = fatal.partial
            status['sources_failed'].append(source)
            log(f"[AWS] {source}: aborted — {fatal.message}. Keeping "
                f"{len(records)} record(s) already collected.", "error")
        except Exception as ex:
            # Nothing under here is supposed to raise, but an unhandled one
            # used to take the WHOLE collection down (the loop had no guard),
            # discarding every source that had already succeeded.
            records = []
            status['sources_failed'].append(source)
            log(f"[AWS] {source}: collector raised {ex!r} — other sources continue", "error")
        if not records:
            continue
        prefix = LOG_SOURCES[source]['sigma_prefix']
        # Multiple sources can share a sigma_prefix (e.g. all CloudTrail
        # slices). Merge under the prefix so downstream SIGMA + analyzer
        # see them grouped — same convention as Azure.
        results.setdefault(prefix, []).extend(records)
        status['sources_with_data'].append(source)

    total = sum(len(v) for v in results.values())
    log(f"[AWS] Collection complete — {total} records across {len(results)} sources "
        f"({len(status['sources_with_data'])}/{len(status['sources_attempted'])} sources "
        f"returned data, {len(status['errors'])} error(s))", "info")
    return results, status


# =============================================================================
# Offline mode: parse uploaded files
# =============================================================================


def parse_uploaded_logs(
    file_paths: List[str],
    *,
    log_func: Optional[Callable[[str, str], None]] = None,
) -> Dict[str, List[Dict]]:
    """Parse a list of uploaded log files (JSON / JSONL) and group records
    by sigma_prefix, mirroring `services.azure.collectors.parse_uploaded_logs`.

    The auto-detection is keyed by filename (e.g. `cloudtrail*.json` →
    `AWS.CloudTrail`) and by sniffing the records' shape
    (`EventName` + `EventSource` ⇒ CloudTrail; `Service` + `Severity` ⇒
    GuardDuty; etc.). A file matching neither is left out.
    """

    def log(msg: str, level: str = "info") -> None:
        if log_func:
            log_func(msg, level)

    grouped: Dict[str, List[Dict]] = {}
    for path in file_paths:
        if not os.path.exists(path):
            log(f"[AWS] Upload missing: {path}", "warning")
            continue
        try:
            records = _parse_file(path)
        except Exception as ex:
            log(f"[AWS] Failed to parse {path}: {ex}", "warning")
            continue
        if not records:
            continue
        prefix = _detect_prefix_from_filename(os.path.basename(path)) \
            or next((src for src in map(detect_source_type, records) if src), None)
        if not prefix:
            # Nothing in the file looks like an AWS log. It used to be kept as
            # 'AWS.Unknown', so {"not":"cloudtrail"} became a green run over
            # 0 CloudTrail events; skipped, an upload of only such files is
            # refused by the route's no-records check (NEW-R2-004).
            log(f"[AWS] Skipped {os.path.basename(path)}: no record looks like "
                f"CloudTrail, GuardDuty or Access Analyzer", "warning")
            continue
        for r in records:
            r.setdefault('EventSource', prefix)
        grouped.setdefault(prefix, []).extend(records)
        log(f"[AWS] Parsed {len(records)} records from {os.path.basename(path)} → {prefix}", "info")
    return grouped


def _parse_file(path: str) -> List[Dict]:
    """Best-effort JSON / JSONL loader. Returns a list of dicts."""
    with open(path, 'r', encoding='utf-8') as f:
        text = f.read().strip()
    if not text:
        return []
    if text.startswith('['):
        data = json.loads(text)
        return data if isinstance(data, list) else []
    if text.startswith('{') and '"Records"' in text[:200]:
        # AWS sometimes wraps trail events in {"Records":[...]}
        data = json.loads(text)
        return data.get('Records', []) if isinstance(data, dict) else []
    # JSONL fallback
    out: List[Dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


_FILENAME_PREFIX_MAP: List[Tuple[str, str]] = [
    ('cloudtrail', 'AWS.CloudTrail'),
    ('guardduty', 'AWS.GuardDuty'),
    ('accessanalyzer', 'AWS.AccessAnalyzer'),
    ('access_analyzer', 'AWS.AccessAnalyzer'),
]


def _detect_prefix_from_filename(filename: str) -> Optional[str]:
    lower = filename.lower()
    for needle, prefix in _FILENAME_PREFIX_MAP:
        if needle in lower:
            return prefix
    return None


def detect_source_type(record: Dict) -> Optional[str]:
    """Auto-detect which AWS source a single sample record came from.

    Used by the offline uploader. Looks at the record's distinctive
    fields. Same shape as the Azure version.
    """
    if not isinstance(record, dict):
        return None
    # CloudTrail records have EventName + EventSource (or eventName/eventSource).
    if any(k in record for k in ('EventName', 'eventName')) and any(
        k in record for k in ('EventSource', 'eventSource')
    ):
        return 'AWS.CloudTrail'
    # GuardDuty findings have Service + Severity + Type.
    if 'Service' in record and 'Severity' in record and 'Type' in record:
        return 'AWS.GuardDuty'
    # AccessAnalyzer findings have Resource + ResourceType + Status.
    if 'resourceType' in record and 'status' in record and 'resource' in record:
        return 'AWS.AccessAnalyzer'
    return None
