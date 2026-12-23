#!/usr/bin/env python3
"""End-to-end QA for Intact.AI: install, drive, assert, tear down, report.

One command from a box with nothing installed to a finished report. No pauses,
no "now go and run this on the Windows machine".

    python3 qa/run_qa.py                     # everything
    python3 qa/run_qa.py --skip wipe,install # against the box as it stands
    python3 qa/run_qa.py --only preflight    # just check the prerequisites

Credentials come from qa/qa-config.yaml (tracked, blanked on commit) or the
matching QA_* environment variables. Nothing is prompted for and nothing is
passed in argv.

THE HARNESS CANNOT LIVE IN THE TREE IT DELETES. The `wipe` phase removes
/home/tenroot/intact, and qa/ is inside it. So unless --skip wipe is given,
this re-executes itself from a copy outside the repo before touching anything.
That also makes the run honest: the harness verifying the clone is not the copy
that came from the clone, so a broken commit cannot ship a harness that passes
itself.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from lib import config as qa_config      # noqa: E402
from lib import redact as qa_redact      # noqa: E402
from lib import runner as runner_lib     # noqa: E402
from lib import timeline as timeline_lib # noqa: E402

RUNNER_HOME = os.path.expanduser("~/.qa-runner")


def _self_copy_and_exec(argv, run_id):
    """Copy qa/ out of the repo and re-exec from there."""
    dest = os.path.join(RUNNER_HOME, run_id)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(RUNNER_HOME, mode=0o700, exist_ok=True)
    shutil.copytree(HERE, dest)
    os.chmod(dest, 0o700)
    # qa-config.yaml comes along with the copy and carries the sudo password.
    cfg_copy = os.path.join(dest, "qa-config.yaml")
    if os.path.exists(cfg_copy):
        os.chmod(cfg_copy, 0o600)

    print(f"Harness copied to {dest} (the repo is about to be wiped)\n",
          flush=True)
    env = dict(os.environ, QA_ALREADY_RELOCATED="1", QA_RUN_ID=run_id)
    raise SystemExit(subprocess.call(
        [sys.executable, os.path.join(dest, "run_qa.py")] + argv, env=env))


def build_runner(ctx, cfg):
    """Register every phase and put them in the order they must run in.

    Extracted from main() so a test can build the same phase list for a
    given scenario and check it, without a live appliance. The ordering
    here is not cosmetic: a phase whose dependency ends up LATER in the
    list is silently skipped, and a skip is not a failure -- so getting
    it wrong produces a green run that did nothing.
    """
    runner = runner_lib.Runner(ctx)

    from phases import (analysis, blueprints, case_editing, cloud,
                        concurrency, endpoint, endpoint_linux, features,
                        frontend, guards, hunts, maintenance,
                        memory_plumbing, pipelines, platform, restart,
                        scheduler, support, upgrade, workflows, wrapup)
    platform.register(runner, cfg)
    endpoint.register(runner, cfg)
    # The Linux profile: enrol the appliance itself as an endpoint, then drive
    # the backend's HTTP surface directly. Both self-register only when their
    # config flag is on, so an operator's existing Windows run is unchanged.
    endpoint_linux.register(runner, cfg)
    features.register(runner, cfg)
    # The page an operator actually opens. Cheap, needs no browser, and
    # catches the entire class where the API is perfect and the
    # dashboard is blank.
    frontend.register(runner, cfg)
    # The validators the product added after real incidents. Cheap, and
    # they sit on paths that were exploitable.
    guards.register(runner, cfg)
    # After the sweep: pipelines dispatch real collections and detection runs,
    # so they need the client enrolled and the API already proven to answer.
    pipelines.register(runner, cfg)
    # Scenario-driven: registers nothing at all unless this run is testing an
    # upgrade route, so an install-only scenario carries no upgrade phases.
    upgrade.register(runner, cfg)
    workflows.register(runner, cfg)
    # After the pipelines have produced a fused case and a filled box: the
    # Case Analysis surface, a fleet hunt, and the memory plumbing. Each is its
    # own phase rather than more checks inside `pipelines`, so the coverage
    # floor in qa/coverage.py tracks them individually and a silent skip fails.
    hunts.register(runner, cfg)
    memory_plumbing.register(runner, cfg)
    analysis.register(runner, cfg)
    # Before case_editing, whose zoom re-scopes the case: this needs the
    # report intact to prove a collision does not eat it.
    concurrency.register(runner, cfg)
    # The EDITING half of Case Analysis, after the reading half: the drill-
    # downs, manual timeline facts, and the zoom that re-scopes the case.
    # case_zoom is destructive by design, so it must come after every phase
    # that reads the case whole.
    case_editing.register(runner, cfg)
    # Recurring collection: the automation nobody watches, whose
    # failure mode is silence rather than an error.
    scheduler.register(runner, cfg)
    # The cloud modules' OFFLINE path: no credentials, no network, and
    # the only coverage AWS/Azure have ever had.
    cloud.register(runner, cfg)
    # The unit of work everything else dispatches: an operator's own
    # blueprint must round-trip, and a shipped one must be undeletable.
    blueprints.register(runner, cfg)
    # LAST before the purge: restarts the backend and re-reads everything
    # written above. It needs that state to exist, and it is disruptive,
    # so nothing that asserts on a steady box may follow it.
    restart.register(runner, cfg)
    # The artifact operators send to vendors. wrapup already collected it
    # and asserted nothing about it.
    support.register(runner, cfg)
    # LAST of the asserting phases. purge_run deletes the evidence every phase
    # above depends on, so it must come after all of them -- and before wrapup,
    # which still has to collect logs and write the report out of the box.
    maintenance.register(runner, cfg)
    # Collection and teardown are registered last so they run after the
    # workflows: collect BEFORE teardown so nothing needed for the report is
    # destroyed, teardown BEFORE the report so its problems appear in it.
    wrapup.register(runner, cfg)
    # Re-register teardown after collect by reordering: endpoint registered it
    # early (it needs `enrol`), so move it to just before the report.
    _reorder(runner, "teardown", before="report")
    _reorder(runner, "teardown_linux", before="report")

    # On an upgrade scenario the module checks must run against the box the
    # upgrade LEFT BEHIND, not the one it started from. Registration order puts
    # them before the upgrade, which would prove the old box worked and say
    # nothing about the new one — so they move after the verification.
    #
    # enrol_linux moves with them: the client is what the collection pipelines
    # drive, and enrolling before an upgrade that recreates Velociraptor proves
    # the wrong thing.
    if any(p["name"] == "upgrade" for p in runner.phases):
        # `security` goes with them. It asserts TODAY's hardening -- 0600 on
        # every secret, no unauthenticated /api/cases, Elasticsearch closed to
        # the LAN -- and intact-20260726 predates all of it, so running it
        # against the box an upgrade STARTS from reported nine failures that
        # are simply what that release was. The hardening that matters is the
        # box you end up with.
        # Everything that must run against the box the upgrade LEFT BEHIND,
        # in dependency order -- _reorder inserts each before `collect`, so this
        # list IS the resulting order.
        #
        # The analysis, hunt, memory and purge phases move WITH pipelines rather
        # than staying where they register: they depend on `features` and
        # `pipelines`, and this reorder puts those after the upgrade. Leaving
        # them behind is not a crash -- their needs are simply never met, so
        # they skip, and a skip is not a failure. tests/test_qa_harness.py
        # caught exactly that, which is what it is for.
        moving = ["security", "enrol_linux", "features", "frontend_smoke",
                  "guards",
                  "pipelines",
                  "hunt_linux", "memory_plumbing",
                  "case_read", "case_report", "case_export", "case_mutations",
                  "concurrency",
                  "case_surfaces", "case_timeline_edit", "case_zoom",
                  "scheduler", "cloud_offline", "cloud_azure",
                  "blueprints", "restart_survival", "support_bundle",
                  "purge_scan",
                  # LAST: it deletes the evidence every phase above asserts on.
                  "purge_run"]

        # `auth` moves ONLY for the shell routes. intact-20260615 has no auth
        # system at all, so on those the dashboard can only be claimed once the
        # upgrade has put one there.
        #
        # A dashboard upgrade is the opposite case and moving `auth` broke it
        # outright: the ui_online and ui_import routes are DRIVEN through the
        # authenticated API, so the upgrade phase declares needs=("auth",). With
        # auth reordered after it, that dependency was unmet, the upgrade phase
        # was SKIPPED -- and a skip is not a failure, so all four UI scenarios
        # could report green having never performed an upgrade at all. Exactly
        # the silent false pass this suite exists to prevent.
        import scenarios
        route = scenarios.route_for(cfg.scenario) or ""
        if not route.startswith("ui_"):
            moving.insert(0, "auth")

        for name in moving:
            _reorder(runner, name, before="collect")

        # A dashboard upgrade is driven through the API, so `auth` stays early
        # -- and the hop has to come before it, because the box being claimed
        # only has an auth system once the hop has put one there. The shell
        # routes need no such move: auth is already late for them, and the hop
        # sits before the upgrade by registration order.
        if route.startswith("ui_") and any(p["name"] == "hop"
                                           for p in runner.phases):
            _reorder(runner, "hop", before="auth")
    return runner


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="comma-separated phases to run")
    ap.add_argument("--skip", help="comma-separated phases to skip")
    ap.add_argument("--run-id", help="reuse a run id (for a resumed run)")
    ap.add_argument("--no-relocate", action="store_true",
                    help="do not copy the harness out of the repo first")
    args = ap.parse_args()

    only = set(filter(None, (args.only or "").split(",")))
    skip = set(filter(None, (args.skip or "").split(",")))

    try:
        cfg = qa_config.load()
    except qa_config.ConfigError as exc:
        print(f"\n{exc}\n", file=sys.stderr)
        return 2

    run_id = args.run_id or os.environ.get("QA_RUN_ID")

    # Relocate unless the wipe is being skipped — no wipe, no self-deletion.
    wipe_will_run = "wipe" not in skip and (not only or "wipe" in only)
    relocated = os.environ.get("QA_ALREADY_RELOCATED") == "1"
    if wipe_will_run and not relocated and not args.no_relocate:
        run_dir, run_id = timeline_lib.new_run(cfg)
        _self_copy_and_exec(sys.argv[1:], run_id)

    run_dir, run_id = timeline_lib.new_run(cfg, run_id)

    redactor = qa_redact.Redactor(cfg.secrets())
    tl = timeline_lib.Timeline(run_dir, run_id, redactor=redactor)
    ctx = runner_lib.PhaseContext(cfg, tl, run_dir, {}, redactor)
    runner = build_runner(ctx, cfg)

    print("=" * 78)
    print(f"Intact.AI QA — {run_id}")
    print(f"  platform : {cfg.platform_host}")
    print(f"  windows  : {cfg.windows_host or 'none — Linux-only run'}")
    print(f"  results  : {run_dir}")
    print(f"  phases   : {', '.join(p['name'] for p in runner.phases)}")
    if skip:
        print(f"  skipping : {', '.join(sorted(skip))}")
    print("=" * 78 + "\n")

    tl.event("run_begin", detail={
        "platform": cfg.platform_host, "windows": cfg.windows_host,
        "commit": _git_head(cfg.repo_dir), "relocated": relocated})

    results = runner.run(only=only or None, skip=skip or None)
    counts = runner_lib.summarize(results)

    # RE-WRITTEN HERE, after every phase has a verdict. The `report` phase
    # writes results.json too, but it writes it from inside itself -- so its
    # own result does not exist yet and is missing from the file. That is not
    # cosmetic: the report phase is where the redaction canary and the
    # credential scan run, so a run that found a real secret leak wrote
    # "fail: 0", and CI passed the job. Anything that report itself catches
    # could never fail a build.
    _write_results_json(run_dir, tl.run_id, results, counts)

    tl.event("run_end", status="ok" if not counts.get("fail") and
             not counts.get("error") else "fail", detail=counts)

    print("\n" + "=" * 78)
    for r in results.values():
        mark = {"pass": "✓", "fail": "✗", "error": "!", "skip": "-"}.get(r.status, "?")
        extra = f"  ({r.skipped_because})" if r.skipped_because else ""
        print(f"  {mark} {r.name:<14} {r.status or '?':<7} {r.duration_s or 0:>6}s{extra}")
    print("=" * 78)
    print(f"  passed {counts.get('pass', 0)}   failed {counts.get('fail', 0)}   "
          f"errored {counts.get('error', 0)}   skipped {counts.get('skip', 0)}")
    print(f"\n  Report:   {os.path.join(run_dir, 'REPORT.md')}")
    print(f"  Timeline: {os.path.join(run_dir, 'timeline.md')}\n")

    return 1 if (counts.get("fail") or counts.get("error")) else 0


def _write_results_json(run_dir, run_id, results, counts):
    """The machine-readable verdict, written once every phase has finished."""
    payload = {"run_id": run_id, "counts": counts,
               "phases": [r.to_dict() for r in results.values()]}
    with open(os.path.join(run_dir, "results.json"), "w",
              encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)


def _reorder(runner, name, before):
    """Move a registered phase so it runs just before another."""
    phases = runner.phases
    moving = next((p for p in phases if p["name"] == name), None)
    anchor = next((i for i, p in enumerate(phases) if p["name"] == before), None)
    if moving is None or anchor is None:
        return
    phases.remove(moving)
    anchor = next(i for i, p in enumerate(phases) if p["name"] == before)
    phases.insert(anchor, moving)


def _git_head(repo_dir=None):
    """The commit under test.

    Takes the repo from the config rather than a hard-coded /home/tenroot/intact:
    CI installs to /mnt/intact, and a wrong path here silently reported the
    commit of whatever tree happened to be at the old location — or None, which
    is worse, because the report then names no commit at all."""
    try:
        r = subprocess.run(["git", "-C", repo_dir or "/home/tenroot/intact",
                            "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True, timeout=15)
        return r.stdout.strip() or None
    except Exception:                                         # noqa: BLE001
        return None


if __name__ == "__main__":
    sys.exit(main())
