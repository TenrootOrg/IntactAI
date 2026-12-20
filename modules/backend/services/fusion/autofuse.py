"""Fuse a case by itself, shortly after its data stops arriving.

WHY A DEBOUNCE AND NOT A FUSE PER RUN
A fuse rebuilds the WHOLE case graph — measured on a live appliance at 29s for
one 9-host capture and 53s for two — because its cost is O(all data in the case),
not O(the run that just landed). Fusing on every terminal run would make a
20-host hunt fire twenty full rebuilds, each slower than the last, for one
useful result. So a landing run only ARMS a timer; each new landing re-arms it,
and the fuse happens once the case has been quiet for QUIET_SECONDS.

WHAT HAPPENS AFTER THE GRAPH IS REBUILT
The report is re-narrated too. This used to be the opposite — the automatic path
built the graph and deliberately left the narrative frozen, because narrating is
the billed half and rewriting it under a reading analyst is rude. What that
actually produced was a case whose numbers moved while its Executive Summary
still described the previous collection, and a banner asking the operator to
press a button to fix it. Nobody pressed it, so the report an analyst read was
routinely behind its own data.

So: new data lands -> quiet period -> graph rebuilt -> report + advisory
regenerated, WITH the model when one is configured and with the deterministic
air-gap narrator when one is not. The report step is separate from the fuse (the
fuse is still `allow_llm=False`), for two reasons: the graph must land quickly
and unconditionally even if narration fails, and the LLM narration is the same
background, lock-guarded, progress-reporting path the Regenerate button uses, so
the case view's existing `report_generating` poll shows it happening.

WHAT IT STILL WILL NOT DO
  - It never fires for a triage, timeline, identity or chat edit. Only a MEMBER
    RUN reaching a terminal state arms it (workflow_service.update_run_status,
    AGENTIC_TYPES) — those edits re-fuse through their own paths and never come
    through here, so an operator working the case never triggers a billed call.
  - It never fires per artifact. One collection is one run row, and the quiet
    period collapses a whole multi-host hunt into a single rebuild.
  - It never redraws anyone's screen. It updates the stored graph and report; the
    case view picks the new report up on its own.
  - It never runs on a case whose operator turned it off. The narration half is
    ON by default (`auto_report`) but only when the new data actually changed what
    the case holds: a collection whose events fall outside the case's time window
    cannot change what the report describes, so re-narrating would buy the
    identical text. Untick it per case to spend nothing automatically.

WHAT IT MUST NOT DROP
The previous background path wrapped its fuse in `except: pass`, so a fuse that
collided with another simply vanished and left the graph stale with no banner and
nothing in the log. Here a collision RE-ARMS (bounded), and both the retry and
the final give-up are written to the case activity log.

TESTABILITY
Collaborators are imported lazily through _store() rather than at module import,
so a test can substitute a fake without pulling the backend in. The delays are
module-level and monkeypatchable, so tests drive real timers in milliseconds
instead of sleeping.
"""

from __future__ import annotations

import threading

# Quiet period after the last run lands before the case is fused. Short: the
# timer RE-ARMS on every landing run, and a fuse never starts while a member run
# is still importing (see _fire), so a multi-host hunt still produces ONE fuse —
# it just starts seconds after the last row lands instead of a minute later.
QUIET_SECONDS = 5.0
# A member run is still writing its rows. Fusing now would build the graph from
# half an import, so wait for it rather than fuse early.
IMPORTING_RETRY_SECONDS = 5.0
MAX_IMPORTING_RETRIES = 360           # 30 minutes of a long import
# A fuse was already running. Wait a little and try again rather than dropping
# this data on the floor until someone clicks Refusion.
BUSY_RETRY_SECONDS = 30.0
MAX_BUSY_RETRIES = 10
# A report was already being generated when the fuse finished — an LLM narrative
# runs for minutes, so a second burst of data can easily land inside one. Retry
# rather than leave the report describing the data from two collections ago.
REPORT_RETRY_SECONDS = 60.0
# Consecutive automatic fuses that vanished before automatic fusing stands down
# for the case — see the crash-loop breaker in _fire. Two, because a restart
# kills one fuse and an out-of-memory case kills every one.
MAX_INCOMPLETE_FUSES = 2
# Startup catch-up keeps its own spacing: ten cases with unfused data must not
# rebuild ten graphs at once on a box that has just come up.
CATCHUP_STAGGER_SECONDS = 30.0
MAX_REPORT_RETRIES = 5

_TIMERS: dict = {}
_REPORT_TIMERS: dict = {}
_GUARD = threading.Lock()


def _store():
    from services.fusion import store          # lazy: keeps this module testable
    return store


def _enabled(store, case_id, d):
    """Automatic fusion is ALWAYS ON — there is no user-facing setting for it.

    It was briefly a checkbox in the Configuration rail and that was the wrong
    call: folding new data into the graph is not a preference, it is what the
    product does, and an operator has no basis on which to decide it. The
    checkbox is gone.

    The stored key is still honoured, with no UI to set it. This is a SUPPORT
    escape hatch, not a feature: if automatic fusion ever misbehaves on a customer
    appliance, `auto_fuse: false` on the case row stops it without a rebuild or a
    downgrade. Absent — which is every case — reads as ON.
    """
    return d.get("auto_fuse") is not False


def _report_enabled(d):
    """Should the automatic fuse also re-narrate the report? By default YES, but
    only when the fuse actually changed what the case holds.

    This half SPENDS MONEY when a model is configured, which the graph half never
    does. A case is filtered by a time window, a severity floor and a host set, so
    data landing outside them changes nothing the report describes and
    re-narrating buys the identical text — see _case_data_changed.
    """
    return d.get("auto_report") is not False


def _case_data_changed(before, after) -> bool:
    """Did the fuse actually change what the SELECTED SCOPE holds?

    Compared on that scope's own counts — the case's when none is selected. It is
    exactly the question being asked: the fuse rebuilt the case under its window,
    severity floor and host set, and the scope then narrows it to the window the
    operator is reading through. If findings, entities and links all come back the
    same, the new data cannot change what this report says. Unknown (a legacy case
    with no counts) reads as CHANGED — never skip a report on ignorance.
    """
    if not before or not after:
        return True
    keys = ("findings", "entities", "links", "cross_host", "hosts")
    return any(before.get(k) != after.get(k) for k in keys)


def cancel(case_id) -> bool:
    """Stop a pending auto-fuse (case deleted, or the operator opted out)."""
    cancelled = False
    with _GUARD:
        t = _TIMERS.pop(case_id, None)
        rt = _REPORT_TIMERS.pop(case_id, None)
    for timer in (t, rt):
        if timer is not None:
            timer.cancel()
            cancelled = True
    return cancelled


def pending(case_id) -> bool:
    with _GUARD:
        return case_id in _TIMERS


def schedule(case_id, reason="new data", *, delay=None, _attempt=0, _busy=0) -> bool:
    """Arm (or re-arm) the auto-fuse for a case. Returns True if armed.

    Cheap and non-blocking on purpose: this is called from inside
    update_run_status, which holds the per-run lock. It must never fuse inline,
    read the case, or touch the database.
    """
    if not case_id:
        return False
    wait = QUIET_SECONDS if delay is None else delay
    with _GUARD:
        old = _TIMERS.pop(case_id, None)
        if old is not None:
            old.cancel()                       # re-arm: the case is still busy
        t = threading.Timer(wait, _fire, args=(case_id, reason, _attempt, _busy))
        t.daemon = True                        # never hold up a shutdown
        _TIMERS[case_id] = t
        t.start()
    if old is None and _attempt == 0 and _busy == 0:
        _announce(case_id, reason, wait)       # a FRESH quiet window — say so
    return True


def _announce(case_id, reason, wait) -> None:
    """Tell the operator IMMEDIATELY that their data landed and a fuse is coming.

    Until this existed the case log went silent for the entire quiet period:
    a workflow finished, nothing was written anywhere, and a minute later
    "Refusion · starting" appeared from nowhere. Reported from a live appliance
    as "nothing happens immediately" -- which was exactly right, and made a
    working debounce indistinguishable from a system that had missed the data.

    Written from a throwaway thread, never inline. schedule() is called from
    inside update_run_status while it holds that run's lock, and its contract is
    explicit that it must not touch the database -- a case-log write is a
    read-modify-write of a row, and doing it here would stall the status update
    that carries the run's actual result.

    Only on a FRESH quiet window. A multi-host hunt re-arms this timer once per
    landing run, and the entire point of the debounce is that twenty runs
    produce ONE rebuild -- so they produce one line, not twenty.
    """
    def _write():
        try:
            store = _store()
            # Announce only what is really going to happen. schedule() cannot
            # check this itself -- it runs under a lock and must not read the
            # database -- but this thread can, and a stray or catch-up arming on
            # a case with nothing outstanding must stay silent rather than
            # promising a rebuild that _fire will correctly decline to do.
            d = store.get_case(case_id)
            if not d or not _enabled(store, case_id, d):
                return
            if not store.stale_member_runs(case_id, d):
                return
            store.log_case_event(
                case_id, "New data landed", "info",
                f"{reason} — fusing once the case has been quiet for "
                f"{int(wait)}s (more data arriving restarts that wait)")
        except Exception as e:                 # noqa: BLE001 — telemetry only
            print(f"[AUTOFUSE] could not log arming for {case_id}: {e}", flush=True)
    threading.Thread(target=_write, name=f"autofuse-announce-{case_id}",
                     daemon=True).start()


def catch_up(stagger=None) -> int:
    """Arm a fuse for every case that already has unfused data. Returns how many.

    Timers live in memory, so data that landed in the minute before a backend
    restart would otherwise sit unfused until ANOTHER run happened to arrive —
    the operator would see the banner and have to click, which is exactly the
    manual step this feature exists to remove. Called once at startup.

    Staggered rather than fired together: the per-case fuse locks are independent,
    so ten cases would otherwise rebuild ten graphs at once on a box that has just
    come up. One quiet period apart is roughly one at a time (a fuse measured 29s
    against a 60s period) without needing a real queue.
    """
    step = CATCHUP_STAGGER_SECONDS if stagger is None else stagger
    store = _store()
    armed = 0
    try:
        runs = store._ws().get_all_automation_runs() or []
    except Exception as e:                     # noqa: BLE001 — startup must not fail
        print(f"[AUTOFUSE] catch-up skipped: {e}", flush=True)
        return 0
    for r in runs:
        try:
            if r.get("automation_type") != store.CASE_TYPE:
                continue
            cid = r.get("run_id")
            d = r.get("details") or {}
            if not _enabled(store, cid, d):
                continue
            if not store.stale_member_runs(cid, d):
                continue
            schedule(cid, "startup catch-up", delay=step * (armed + 1))
            armed += 1
        except Exception as e:                 # noqa: BLE001 — one bad case, not all
            print(f"[AUTOFUSE] catch-up skipped {r.get('run_id')}: {e}", flush=True)
    if armed:
        print(f"[AUTOFUSE] catch-up armed {armed} case(s) with unfused data", flush=True)
    return armed


def _importing(store, case_id, d) -> list:
    """Member runs still running or pending (their ids; empty = none). Best-effort:
    an unreadable run list must not block the fuse for ever."""
    out = []
    try:
        for rid in store._members_for_case(case_id, d) or []:
            run = store._ws().get_automation_run(rid)
            if run and run.get("status") in ("running", "pending"):
                out.append(rid)
    except Exception as e:                     # noqa: BLE001
        print(f"[AUTOFUSE] could not check member runs for {case_id}: {e}", flush=True)
    return out


def _fire(case_id, reason="new data", attempt=0, busy=0) -> None:
    """The timer expired: fuse the case if it still wants fusing.

    `attempt` counts importing polls, `busy` counts FusionBusy retries. ONE shared
    counter meant a case that waited 9+ polls on a long import gave up on its very
    first busy hit, with an "after 10 attempts" message that was not true."""
    with _GUARD:
        _TIMERS.pop(case_id, None)
    store = _store()
    try:
        d = store.get_case(case_id)
        if not d:
            return                             # case deleted while we waited
        if not _enabled(store, case_id, d):
            return                             # operator opted out
        stale = store.stale_member_runs(case_id, d)
        if not stale:
            # A RETRY finding the graph current means another fuse caught it up —
            # most often store._FUSE_OWED's catch-up, which rebuilds the graph only.
            # The report this data was owed would then never be written. A fresh
            # arming (attempt 0) stays a no-op: nothing landed for it to describe.
            if attempt or busy:
                try:
                    behind = store.report_stale_runs(case_id, d)
                except Exception:              # noqa: BLE001 — a hint probe, not a fuse failure
                    behind = []
                if behind:
                    _regenerate_report(case_id, d)
            return                             # someone already fused it — no-op
        # AN IMPORT STILL RUNNING IS NOT A QUIET CASE. A member run that is still
        # fetching rows would be fused half-loaded, and the quiet period alone
        # cannot tell the difference — an upload writes nothing to the run for
        # minutes while it pulls a hunt. Wait for it instead.
        running = _importing(store, case_id, d)
        if running:
            if attempt + 1 >= MAX_IMPORTING_RETRIES:
                # Name the run: a hunt or log run left at "running" blocks this for
                # good, and "a member run" gave the operator nothing to go and fix.
                _mins = int(MAX_IMPORTING_RETRIES * IMPORTING_RETRY_SECONDS // 60)
                store.log_case_event(
                    case_id, "Refusion skipped", "warning",
                    f"automatic re-fuse gave up after waiting {_mins} min for "
                    f"{', '.join(map(str, running[:5]))} still marked running — "
                    "the new data is NOT in the graph yet. Finish or stop that run, "
                    "then click Refusion")
                return
            schedule(case_id, reason, delay=IMPORTING_RETRY_SECONDS,
                     _attempt=attempt + 1, _busy=busy)
            return
        # CRASH-LOOP BREAKER. A fuse can die in a way no `except` will ever see:
        # a big case OOMs the process (measured — five 547 MB member runs peaked at
        # 5.6 GB and the kernel killed it). Automatic retry then becomes a loop:
        # fuse dies, backend restarts, catch_up re-arms, fuse dies. A counter is
        # written BEFORE the fuse and cleared after, so a fuse that never returns
        # leaves it raised. A manual Refusion clears it, which is the operator's
        # way back in.
        #
        # TWO STRIKES, NOT ONE. A fuse also vanishes when the backend is simply
        # RESTARTED under it — an update, a redeploy, a host reboot — and one
        # strike could not tell that from an OOM: the case was then locked out of
        # automatic fusing for good, re-announcing it on every restart. Measured on
        # a live case: a deploy at 11:09:19 landed 8 s into an automatic fuse, and
        # the catch-ups at 11:09, 11:22 and 11:53 all stood down. An OOM is
        # DETERMINISTIC — the same case dies the same way every time — while a
        # restart is a one-off. So one retry separates them: a case that dies
        # twice in a row is the loop this exists to break.
        _strikes = int(d.get("auto_fuse_incomplete") or 0)   # legacy True reads as 1
        if _strikes >= MAX_INCOMPLETE_FUSES:
            store.log_case_event(
                case_id, "Refusion skipped", "warning",
                f"the automatic re-fuse did not finish {_strikes} times in a row — "
                "this case is probably too large to fuse in the backend's memory. "
                "Click Refusion to try it by hand; if that also fails, narrow the "
                "case (fewer hosts, a higher severity floor) or split it")
            return
        if _strikes:
            store.log_case_event(
                case_id, "Refusion · retrying", "info",
                "the previous automatic re-fuse did not finish — most often because "
                "the backend restarted under it (an update or a reboot). Trying "
                "once more; if this one fails too, automatic fusing stands down")
        store._merge_case_details(case_id, {"auto_fuse_incomplete": _strikes + 1})
        # NOTE: no log line here on purpose. fuse_case already narrates itself
        # into the case log ("Refusion · starting" through "Refusion complete"
        # with counts), so anything added around it duplicates. The gap this
        # feature was missing is EARLIER — between pressing Fetch and the fuse
        # being armed — and it is filled by the recollect worker, not here.
        # What the SELECTED SCOPE held before the fuse. New data that falls outside
        # the window the operator is reading through changes nothing they can see,
        # and re-narrating it would buy the identical report — see
        # _case_data_changed. For a case with no scope selected this is the whole
        # case's counts, exactly as before.
        try:
            _before = store.scope_counts(case_id) or {}
        except Exception:                          # noqa: BLE001 — never block the fuse
            _before = {}
        try:
            store.fuse_case(case_id,
                            trigger=store.TRIGGER_AUTOMATIC_RUN_LANDED,
                            allow_llm=False,
                            # one report, not two: see _will_narrate
                            defer_report=_will_narrate(d))
            store._merge_case_details(case_id, {"auto_fuse_incomplete": False})
            # The graph is current. Bring the words that describe it up to date
            # too — SEPARATELY, so a narration that fails or is refused never
            # rolls back or re-marks the fuse that just succeeded.
            _regenerate_report(case_id, d, before_counts=_before)
            # New data landed: autopilot works the case again (an enabled case only).
            try:
                from . import autopilot
                if autopilot.enabled(store.get_case(case_id) or {}):
                    autopilot.start(case_id)
            except Exception as e:             # noqa: BLE001 -- autopilot never fails the fuse
                store.log_case_event(case_id, "Autopilot not started", "warning", f"{type(e).__name__}: {e}"[:200])
            # The questions only the organisation can answer: offered once the case is
            # analysed, and again for a new attack story (autopilot on or off).
            try:
                from . import autopilot as _ap
                _ap.offer_questions(case_id)
            except Exception as e:             # noqa: BLE001 -- an offer never fails the fuse
                store.log_case_event(case_id, "Questions for the organisation not offered", "warning",
                                     f"{type(e).__name__}: {e}"[:200])
        except store.FusionBusy:
            # Nothing was attempted, so this is not an incomplete fuse.
            store._merge_case_details(case_id, {"auto_fuse_incomplete": False})
            if busy + 1 >= MAX_BUSY_RETRIES:
                store.log_case_event(
                    case_id, "Refusion skipped", "warning",
                    f"automatic re-fuse gave up after {MAX_BUSY_RETRIES} attempts — "
                    f"the case has been fusing throughout; click Refusion when it settles")
                return
            store.log_case_event(
                case_id, "Refusion deferred", "info",
                f"automatic re-fuse postponed — a fuse is already running "
                f"(attempt {busy + 1}/{MAX_BUSY_RETRIES})")
            schedule(case_id, reason, delay=BUSY_RETRY_SECONDS,
                     _attempt=attempt, _busy=busy + 1)
    except Exception as e:                     # a timer thread must never die loudly
        try:
            st = _store()
            # It raised rather than vanished, so the case is not in the unknown
            # state the flag exists to mark — clear it and let the next run retry.
            st._merge_case_details(case_id, {"auto_fuse_incomplete": False})
            st.log_case_event(
                case_id, "Refusion failed", "error",
                f"automatic re-fuse failed — {type(e).__name__}: {e}")
        except Exception:
            pass


def _will_narrate(d) -> bool:
    """True when the report step after this fuse will write the report WITH THE
    MODEL. The fuse then writes no offline report of its own for a case that has
    none yet -- a first scan used to produce the offline report and, minutes
    later, the AI one over it. Same two questions _regenerate_report asks."""
    try:
        from services.fusion import llm_sim
        return bool(_report_enabled(d or {}) and llm_sim._use_real())
    except Exception:                          # noqa: BLE001 — no model is not an error
        return False


def _regenerate_report(case_id, d=None, attempt=0, before_counts=None) -> None:
    """Re-narrate a case whose graph just changed under it.

    Narrates with the model when one is configured and with the deterministic
    air-gap narrator when one is not — the operator gets a current report either
    way, which is the whole point. `llm_sim._use_real()` is the SAME question the
    manual path asks, so an appliance with no model, no key or no route takes the
    free path here rather than spending a connection timeout on every collection.

    Both paths go through `regenerate_report_async`, which holds the per-case
    report lock either way — that lock is why. With a model the work is two
    sequential calls (measured at 5m29s on a real case), so it moves to a thread,
    sets `report_generating` for the case view's poll, and returns at once rather
    than parking this timer. Without one it is a string render and answers inline.
    What matters is that a deterministic automatic report and an operator's LLM
    report can now be in flight together, and whichever finished last used to
    overwrite the other.

    Every failure here is contained. The graph is already saved and correct; a
    report that could not be written is worth a line in the activity log and
    nothing more, because the alternative — letting it escape — lands in _fire's
    handler, which would blame the fuse and clear a flag it did not set.

    IT MUST NOT PAY TWICE. Reaching here supersedes any retry already armed for
    this case, so the first thing it does is cancel one. Without that: a retry is
    waiting on a busy report, new data lands, _fire regenerates successfully, and
    the orphaned retry fires a minute later and buys a second narration of data
    the report already describes. _fire_report guards the same thing from the
    other side.
    """
    store = _store()
    _cancel_report_retry(case_id)
    try:
        if d is None:
            d = store.get_case(case_id) or {}
        if not d:
            return                             # case deleted while we waited
        if not _report_enabled(d):
            # Say so ONCE, where the operator looks: the graph moved, the words
            # did not. Silence here is what made "is my report current?" a
            # question nobody could answer from the screen.
            store.log_case_event(
                case_id, "Report · not refreshed", "info",
                "the new data is in the case graph; the report still describes what "
                "came before it. Click Regenerate report to bring it up to date "
                "(this one spends tokens), or tick the automatic option in "
                "Configuration.")
            return
        try:
            _after = store.scope_counts(case_id) or {}
        except Exception:                          # noqa: BLE001
            _after = {}
        # A case with NO report yet always gets one: the fuse may have left it to this
        # step (defer_report), and "nothing changed" cannot be true of nothing.
        _has_report = bool((store.get_case(case_id) or {}).get("report_md"))
        if _has_report and before_counts is not None and not _case_data_changed(before_counts, _after):
            # Outside the selected scope's window, or filtered out by the case's
            # severity floor or host set. Re-narrating would spend a full model run
            # to produce the same words.
            _sid = store._active_scope_id(d)
            # The fuse marks a reused report "possibly behind" (report_dirty). This
            # one is not: nothing it describes changed. Left set, the page said
            # "This report is older than your latest changes (triage, Timeline...)"
            # about a report the line below calls current. Put the mark back to
            # what it was BEFORE the fuse (`d`), so a report that really was behind
            # an earlier triage edit still says so.
            try:
                store._merge_case_details(case_id, {"report_dirty": bool(d.get("report_dirty"))})
            except Exception:                      # noqa: BLE001 — a hint, never a failure
                pass
            store.log_case_event(
                case_id, "Report · already current", "info",
                ("the new data is outside the scope you are reading"
                 if _sid != store.FULL_SCOPE_ID else
                 "the new data is outside this case's time window, severity floor or "
                 "host set")
                + " — nothing this report describes changed, so none was generated. "
                  "Other saved scopes keep their own reports; open one to refresh it.")
            return
        use_llm = False
        try:
            from services.fusion import llm_sim
            use_llm = bool(llm_sim._use_real())
        except Exception:                      # noqa: BLE001 — no model is not an error
            use_llm = False
        try:
            store.regenerate_report_async(case_id, use_llm=use_llm)
        except store.ReportGenerationBusy:
            # A report is mid-flight — an LLM one runs for minutes, so a second
            # collection landing inside that window is ordinary, not exceptional.
            # Retrying matters: the in-flight report was started from the PREVIOUS
            # graph and will finish describing data the case has already moved past.
            if attempt + 1 >= MAX_REPORT_RETRIES:
                store.log_case_event(
                    case_id, "Report not refreshed", "warning",
                    f"the automatic report gave up after {MAX_REPORT_RETRIES} attempts — "
                    f"a report has been generating throughout; click Regenerate report "
                    f"once it settles")
                return
            store.log_case_event(
                case_id, "Report refresh deferred", "info",
                f"a report is already being generated — retrying "
                f"(attempt {attempt + 1}/{MAX_REPORT_RETRIES})")
            _schedule_report(case_id, attempt + 1)
    except Exception as e:                     # noqa: BLE001 — never escape into _fire
        try:
            _store().log_case_event(
                case_id, "Report refresh failed", "error",
                f"the graph was rebuilt, but the report could not be regenerated — "
                f"{type(e).__name__}: {e}")
        except Exception:
            pass


def _cancel_report_retry(case_id) -> None:
    """Disarm a pending report retry. Whatever is calling this is about to do the
    retry's job, so letting it also fire is a duplicate — and a billed one."""
    with _GUARD:
        t = _REPORT_TIMERS.pop(case_id, None)
    if t is not None:
        t.cancel()


def _schedule_report(case_id, attempt) -> None:
    """Arm a retry of the report step alone. Its own timer registry: re-arming the
    FUSE would be wrong — the graph is already current, so _fire would find nothing
    stale and return before ever reaching the report."""
    with _GUARD:
        old = _REPORT_TIMERS.pop(case_id, None)
        if old is not None:
            old.cancel()
        t = threading.Timer(REPORT_RETRY_SECONDS, _fire_report, args=(case_id, attempt))
        t.daemon = True
        _REPORT_TIMERS[case_id] = t
        t.start()


def _fire_report(case_id, attempt) -> None:
    """The retry timer expired: re-narrate, but only if that is still needed.

    The mirror of _fire's `if not stale: return` — and for the same reason. This
    retry exists because a report was busy a minute ago; by now that report may
    have finished and already covered this data, or an operator may have pressed
    Regenerate themselves. Narrating anyway would rewrite a current report with
    an identical one, and on a box with a model configured that costs real money.

    report_stale_runs is the honest answer to "does the written report reflect
    every completed member run", now that regenerate_report stamps report_run_ids.
    A legacy case that has a report but no tracking answers "not behind", so the
    retry stands down — the conservative direction: a missed refresh is visible
    and fixable, a surprise bill is neither.
    """
    with _GUARD:
        _REPORT_TIMERS.pop(case_id, None)
    store = _store()
    try:
        if not store.report_stale_runs(case_id):
            return                             # someone already covered this data
    except Exception:                          # noqa: BLE001 — a broken probe must
        pass                                   # not strand the report behind forever
    _regenerate_report(case_id, None, attempt)
