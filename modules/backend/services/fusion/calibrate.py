"""Calibration harness — score the fusion findings against ground-truth labels
on the committed real purple-team fixtures (clean + attack), and sweep thresholds.

This is the feedback loop that turns hardcoded thresholds (anomaly cutoffs, SIGMA
min-severity, coordinated-activity min-rules/tactics) from guesses into values tuned
to a measurable target: **recognize the simulated attack with zero false positives on
the clean box.** Finding-level precision/recall (the FP we chase is a spurious finding).

Run inside the backend container:
    python3 -m services.fusion.calibrate            # prints per-fixture P/R/F1
"""

from __future__ import annotations

import inspect
import json
import os
from datetime import datetime, timezone

from . import correlate, store, severity as sev
from .mappers import map_agentic

FIX_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def load_fixture(name: str) -> dict:
    with open(os.path.join(FIX_DIR, f"{name}.json")) as f:
        return json.load(f)


def load_labels() -> dict:
    with open(os.path.join(FIX_DIR, "labels.json")) as f:
        return json.load(f)


# The floor a new case starts with (store.create_case's default). Calibration used to
# fuse at "informational", scoring rows a default case drops at ingest and at
# _findings_floor; read from production so the two cannot drift apart.
CASE_MIN_SEVERITY = inspect.signature(store.create_case).parameters["min_severity"].default

# The fixtures carry no collection time, so every fuse is pinned to one fixed instant
# (later than any fixture row): it stamps undated current-state rows the way a run's
# created_at does in production, and anchors the default case window. Fixed, not
# now(), so a score never drifts with the wall clock.
CAL_REF = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _case_window(window):
    """The fuse bound a new case uses: an auto window is [created-10y, open end]
    (store._default_window, then store._fuse_bound); a fixture window that leaves a
    bound blank gets the same default filled in."""
    dw = store._default_window(CAL_REF)
    tw = dict(window or {})
    auto = not (tw.get("start") or tw.get("end"))
    if not tw.get("start"):
        tw["start"] = dw["start"]
    if auto:
        tw["end"] = None
    elif not tw.get("end"):
        tw["end"] = dw["end"]
    return tw


def _contribution(fx: dict):
    # Same ingest as every production Velociraptor path: the artifact allowlist and the
    # source relabel. Without the allowlist, attack2's netstat, services and scheduled-task
    # rows were scored here although a case never fuses them.
    ents, rels = map_agentic(store._filter_supported(fx["collected_data"]), run_id=fx["run_id"],
                             hostnames={fx["client_id"]: fx["hostname"]},
                             collected_at=CAL_REF.strftime("%Y-%m-%dT%H:%M:%S"))
    store._relabel_source(ents, rels, "agentic", "velociraptor")
    return ents, rels


def build_baseline(name: str) -> dict:
    """Per-environment 'normal' fingerprint from a clean fixture (delegates to the
    shared correlate.baseline_fingerprint so calibration and production agree)."""
    return correlate.baseline_fingerprint(fuse(name))


def fuse(name: str, *, baseline=None, window=None):
    """Fuse a fixture into a graph the way a new case would. (The old fallback that
    retried without baseline/window on TypeError is gone: it also caught a TypeError
    raised inside assemble and then scored a different, unfiltered fuse.)"""
    fx = load_fixture(name)
    return correlate.assemble(name, [_contribution(fx)], [fx["run_id"]],
                              baseline=baseline, window=_case_window(window),
                              min_severity=CASE_MIN_SEVERITY)


def _matches(finding, spec) -> bool:
    if spec.get("title_contains", "").lower() not in finding.title.lower():
        return False
    floor = spec.get("min_severity")
    return (not floor) or sev.at_least(finding.severity, floor)


def score(graph, label: dict) -> dict:
    """Finding-level precision/recall against a label.
    Read P as "no forbidden finding fired", not as true precision: unlabelled findings
    on an attack fixture are not counted against it. The clean fixture with no baseline
    (every medium+ finding there is a false positive) is the real false-positive number.
    - recall: fraction of expected_findings present.
    - FP sources: any finding matching must_not_fire_titles at medium or above
      (a baseline-lowered low row is shown, not alarmed on), OR (when expected is
      empty) any finding >= must_not_fire_min_severity."""
    findings = list(graph.findings)
    expected = label.get("expected_findings") or []
    tp = sum(1 for spec in expected if any(_matches(f, spec) for f in findings))
    fn = len(expected) - tp

    fp = 0
    bad_titles = [t.lower() for t in (label.get("must_not_fire_titles") or [])]
    floor = label.get("must_not_fire_min_severity")
    for f in findings:
        if any(b in f.title.lower() for b in bad_titles) and sev.at_least(f.severity, "medium"):
            fp += 1
        elif floor and not expected and sev.at_least(f.severity, floor):
            fp += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 3),
            "recall": round(recall, 3), "f1": round(f1, 3),
            "n_findings": len(findings)}


def evaluate(verbose=True, *, with_baseline=True) -> dict:
    """Score every labeled fixture, using each fixture's named baseline + window.
    with_baseline=False scores what a new case shows: production builds no baseline on
    its own (only analysts' saved dispositions), so the clean fixture's false positives
    there are the ones an analyst actually meets."""
    labels = load_labels()
    out = {}
    for name, label in labels.items():
        if name.startswith("_"):
            continue
        baseline = (build_baseline(label["baseline"])
                    if with_baseline and label.get("baseline") else None)
        g = fuse(name, baseline=baseline, window=label.get("window"))
        out[name] = score(g, label)
        if verbose:
            s = out[name]
            print(f"{name:8} P={s['precision']} R={s['recall']} F1={s['f1']} "
                  f"(tp={s['tp']} fp={s['fp']} fn={s['fn']}, findings={s['n_findings']})")
    if verbose and out:
        macro_f1 = sum(s["f1"] for s in out.values()) / len(out)
        print(f"--- macro-F1 = {round(macro_f1, 3)} "
              f"(target: clean P=1.0, attack R=1.0; P counts only forbidden findings) ---")
    return out


def sweep(titles_grid=(2, 3, 4, 5), techniques_grid=(2, 3)) -> list:
    """Grid-sweep the coordinated-activity thresholds over the labeled fixtures and
    report each config's macro-F1 — so the operating point is chosen against ground
    truth (recognise the attack, zero FP on clean), not guessed."""
    rows = []
    saved = (correlate.COORD_MIN_TITLES, correlate.COORD_MIN_TECHNIQUES)
    try:
        for mt in titles_grid:
            for ta in techniques_grid:
                correlate.COORD_MIN_TITLES, correlate.COORD_MIN_TECHNIQUES = mt, ta
                res = evaluate(verbose=False)
                raw = evaluate(verbose=False, with_baseline=False)
                macro = sum(s["f1"] for s in res.values()) / max(len(res), 1)
                clean_fp = res.get("clean", {}).get("fp", 0)
                clean_fp_new = raw.get("clean", {}).get("fp", 0)
                attack_r = res.get("attack", {}).get("recall", 0)
                rows.append({"min_titles": mt, "min_techniques": ta, "macro_f1": round(macro, 3),
                             "clean_fp": clean_fp, "clean_fp_new_case": clean_fp_new,
                             "attack_recall": attack_r})
    finally:
        correlate.COORD_MIN_TITLES, correlate.COORD_MIN_TECHNIQUES = saved
    rows.sort(key=lambda r: (-r["macro_f1"], r["clean_fp"], -r["min_titles"]))
    # clean_fp_new_case: the same thresholds on a new case (no baseline), so a threshold
    # is never chosen because a baseline hid the noise an analyst would meet.
    print("min_titles min_techniques macro_f1 clean_fp clean_fp_new_case attack_recall")
    for r in rows:
        print(f"    {r['min_titles']:>2}        {r['min_techniques']:>2}        "
              f"{r['macro_f1']:>5}     {r['clean_fp']:>2}        {r['clean_fp_new_case']:>3}"
              f"               {r['attack_recall']}")
    return rows


if __name__ == "__main__":
    import sys
    if "/app" not in sys.path:
        sys.path.insert(0, "/app")
    evaluate()
    print("\n=== as a new case (no baseline) ===")
    evaluate(with_baseline=False)
    if "--sweep" in sys.argv:
        print("\n=== threshold sweep ===")
        sweep()
