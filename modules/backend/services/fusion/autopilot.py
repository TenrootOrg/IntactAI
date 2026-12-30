"""Autopilot: the case is worked without the analyst, who is asked only where a
confirmation is needed (a possible false positive, something only the organisation knows).

The policy is deterministic -- the story engine's ratings and links, never a model's
say-so -- so text planted in evidence cannot make it apply anything. What it applies goes
through actions.propose + actions.decide (user and origin "autopilot"): journaled on the
case like any card and undoable from the same list.

  MAY apply   true_positive on the findings of story steps rated confirmed / very likely
              in a story linked by EVIDENCE (shared account / indicator, a logon to the
              next host), never by proximity alone; in IR only, a host carrying >= 2 such
              steps is marked compromised (Threat Hunting: a card -- crying wolf costs a
              hunt its credibility).
  NEVER       anything that lowers a finding, identity verdicts, hunts, collections, a
              model rescan, report changes: cards and questions only.
  NOT AGAIN   a host or finding a person already decided, or an autopilot change the
              analyst undid or rejected (kept in details["autopilot_blocked"] once its
              card is gone).
  NOT IT'S    a story made only of things IT also does (remote access, scans, scripts,
              remote execution, autostarts, accounts) yields cards, not changes, and its
              steps go to the questions for the organisation: the evidence alone cannot
              tell an admin's afternoon from an attacker's. It applies only when a step
              is something IT does not do (stolen credentials, injection, ransomware,
              damage or data leaving: it_questions.CATEGORIES, story.DAMAGE_TACTICS).
  NOT ITS OWN a story that rests on autopilot's own changes (a host it marked, a finding
              it confirmed) yields cards, not changes: its verdicts raise the story
              engine's ratings, which would otherwise feed the next run, host by host.
  AT MOST     MAX_AUTO changes a run and MAX_AUTO_CASE on a case; then cards only.

Run summaries stay in the case journal. Only open questions and actionable
proposals surface in the shared case chat. No artificial analyst turns are posted.

details["autopilot"] = {"enabled": bool, "by", "at"}: absent = off (cases from before this
feature); store.create_case sets it on. details["autopilot_runs"]: the last RUNS_KEPT runs.
"""
from __future__ import annotations

import threading

from . import actions, case_mode

USER = ORIGIN = "autopilot"
MAX_AUTO = 20                 # automatic changes per run: a bad rating cannot rewrite a whole case
MAX_AUTO_CASE = 60            # ... and over the case's life
LEAD_INTERVAL_S = 1800        # an automatic fuse re-runs the lead agent at most every 30 min
EVIDENCE_PER_RUN = 50         # evidence files autopilot attaches in one run (one per story step)
_EV_FINDINGS, _EV_ROWS = 10, 3  # per file: findings described, raw rows shown for each
RUNS_KEPT = 10
QUESTIONS_KEPT = 20
BUDGET_NEAR = 0.9             # stop the lead agent at 90% of the case's AI budget
STRONG = ("confirmed", "very likely")
_RUNNING, _AGAIN, _RUN_LOCK = set(), set(), threading.Lock()


def _store():
    from . import store                  # store imports the modules that import this: late
    return store


def enabled(d) -> bool:
    """On for every investigation case unless switched off explicitly ("it should always be
    autopilot", 2026-12-21): an imported case, or one made before autopilot, had no flag and
    stayed off -- with no switch left on the page to turn it on. The built-in Default and
    System cases are not investigations: off unless someone turned it on."""
    d = d or {}
    a = d.get("autopilot")
    if isinstance(a, dict) and "enabled" in a:
        return bool(a.get("enabled"))
    return not (d.get("is_default") or d.get("is_system"))


REVIEW, AUTO = "review", "auto"


def decisions(d) -> str:
    """"review" (the default): autopilot prepares each decision with its evidence and pictures
    and nothing changes until a person chooses; "auto": it applies what it is sure of, as before.
    "If it finds enough evidence it takes pictures and lets me review it ... a flag, the
    default is to review it, the other option is to do all automatically" (2026-12-21)."""
    a = (d or {}).get("autopilot")
    return AUTO if isinstance(a, dict) and a.get("decisions") == AUTO else REVIEW


def set_decisions(case_id, mode, *, user="system") -> dict:
    if mode not in (REVIEW, AUTO):
        raise ValueError("decisions must be review or auto")
    st = _store()
    val = {"decisions": mode, "decisions_by": user, "decisions_at": st._now_iso()}
    st._ws().mutate_run_details(case_id, lambda d: d.update(autopilot={**(d.get("autopilot") or {}), **val}))
    st.log_case_event(case_id, "Autopilot · decisions " + ("reviewed by a person" if mode == REVIEW else "applied automatically"),
                      "info", f"by {user}")
    return val


def set_enabled(case_id, on, *, user="system") -> dict:
    st = _store()
    val = {"enabled": bool(on), "by": user, "at": st._now_iso()}
    st._ws().mutate_run_details(case_id, lambda d: d.update(autopilot={**(d.get("autopilot") or {}), **val}))
    st.log_case_event(case_id, "Autopilot · " + ("on" if on else "off"), "info", f"by {user}")
    return val


# --- the policy (pure) -------------------------------------------------------------

def _evidence_steps(story) -> list:
    """The steps of `story` held in it by an evidence link. A step's linked_because is
    "<link why> (with <partner>)"; the seed has none, so it counts only when an evidence
    link names it as the partner (a seed joined by proximity stays out)."""
    ev = set(story.get("evidence") or [])
    if not ev:
        return []
    steps = story.get("steps") or []
    linked = [s for s in steps if str(s.get("linked_because") or "").rsplit(" (with ", 1)[0] in ev]
    partners = " ".join(str(s.get("linked_because")) for s in linked)
    seeds = [s for s in steps if not s.get("linked_because")
             and any(f"(with {h}" in partners for h in s.get("hosts") or [])]
    return linked + seeds


def _touched(d) -> tuple:
    """(finding ids, host ids/labels) autopilot may not touch: its own changes the analyst
    undid or rejected stay that way."""
    bl = (d or {}).get("autopilot_blocked") or {}
    fids, hosts = set(bl.get("findings") or []), set(bl.get("hosts") or [])
    for a in actions.list_actions(d):
        # a card sent to the organisation waits for their answer: not proposed again meanwhile
        if a.get("status") == actions._ASKED:
            fids.update((a.get("args") or {}).get("finding_ids") or [])
            continue
        if a.get("origin") != ORIGIN or a.get("status") not in ("undone", "rejected"):
            continue
        args = a.get("args") or {}
        fids.update(args.get("finding_ids") or [])
        hosts.update(x for x in (args.get("host"), args.get("host_label")) if x)
    return fids, hosts


def _own(d) -> tuple:
    """(finding ids, host ids) autopilot itself changed and that still stand, and how many
    automatic changes it has made on this case."""
    fids, hosts, n = set(), set(), 0
    for a in actions.list_actions(d):
        # a card of autopilot's that a PERSON applied is that person's decision, not its own
        if a.get("origin") != ORIGIN or a.get("status") != "applied" or a.get("decided_by") not in (USER, None):
            continue
        n += 1
        args = a.get("args") or {}
        fids.update(args.get("finding_ids") or [])
        hosts.update(x for x in (args.get("host"),) if x)
    return fids, hosts, n


def _attacker_step(step) -> bool:
    """A step IT does not do: its rule is about stolen credentials, injection or damage
    (a non-dual-use CATEGORIES entry), or its tactic is damage or exfiltration."""
    from . import it_questions, story as _story
    c = it_questions.category(step.get("title") or step.get("rule") or "")
    return bool(c and not c[3]) or step.get("tactic") in _story.DAMAGE_TACTICS


def _step_why(st, k, n, s) -> str:
    """One step's case in plain words: which step, what, where, when, how sure, and what ties it."""
    from . import it_questions
    hosts = ", ".join(h for h in s.get("hosts") or [] if not str(h).startswith("+")) or "an unknown host"
    tie = str(s.get("linked_because") or "").strip() or "it starts the story"
    return (f"Story {st.get('n')}, step {k} of {n}: {s.get('title') or 'a detection'} on {hosts}, "
            f"{it_questions._when(s.get('start'))}. Rated {s.get('belief_word') or '?'}; tied to the story by: {tie}.")


def policy_actions(d, stories, *, host_ids=None, cap=MAX_AUTO, review=False) -> list:
    """[(action, args, why, auto)]: auto=True is applied, False is left as a card.
    `host_ids` {story host label: asset id} lets a host a person marked be recognised.
    `review`: nothing is applied, and the verdicts are one card per step -- a person decides
    each step (attack, false positive, expected, or ask the organisation), not a whole story."""
    d, host_ids = d or {}, host_ids or {}
    blocked_f, blocked_h = _touched(d)
    own_f, own_h, n_case = _own(d)
    cap = max(0, min(cap, MAX_AUTO_CASE - n_case))
    # Anything a person already judged is theirs: a verdict, a disposition, a host status.
    decided = {v.get("finding_id") for v in d.get("timeline_validations") or []} | \
              {x.get("target") for x in d.get("dispositions") or []}
    marked = set(_store().host_statuses(d))
    ir = case_mode.of(d) == case_mode.IR
    out, n_auto, done_f, done_h = [], 0, set(), set()
    for st in (stories or {}).get("stories") or []:
        strong = [s for s in _evidence_steps(st) if s.get("belief_word") in STRONG]
        if not strong:
            continue
        why = f"Story {st.get('n')}: linked by {'; '.join(st.get('evidence') or [])[:300]}"
        # A story holding autopilot's own changes is rated partly on them: the analyst decides.
        steps_all = st.get("steps") or []
        self_fed = any(f in own_f for s in steps_all for f in s.get("finding_ids") or []) or \
            any(host_ids.get(h, h) in own_h for s in steps_all for h in s.get("hosts") or [])
        if self_fed:
            why += " (this story includes autopilot's own earlier changes, so it is yours to confirm)"
        dual_only = not any(_attacker_step(x) for x in strong)
        if dual_only:
            why += (" (every step is something IT also does: it waits for you and for the "
                    "organisation's answers)")
        held = self_fed or dual_only
        ids = [f for s in strong for f in s.get("finding_ids") or []
               if f not in decided and f not in blocked_f and f not in done_f]
        ids = list(dict.fromkeys(ids))[:200]          # actions_timeline.MANY_CAP
        if ids and review:
            steps_all_n = len(steps_all)
            for s in [x for x in steps_all if any(x is y for y in strong)]:     # in the story's order
                sids = [f for f in dict.fromkeys(s.get("finding_ids") or [])
                        if f not in decided and f not in blocked_f and f not in done_f][:200]
                if not sids:
                    continue
                k = next((i for i, x in enumerate(steps_all, 1) if x is s), 0)
                sw = _step_why(st, k, steps_all_n, s)
                out.append(("set_verdict_many", {"finding_ids": sids, "status": "true_positive",
                                                 "notes": "autopilot: " + sw[:400]}, sw, False))
                done_f.update(sids)
            ids = []
        if ids:
            auto = n_auto < cap and not held
            out.append(("set_verdict_many", {"finding_ids": ids, "status": "true_positive",
                                             "notes": "autopilot: " + why[:400]},
                        f"{len(ids)} finding(s) in {len(strong)} step(s) rated {'/'.join(STRONG)}; {why}", auto))
            n_auto += auto
            done_f.update(ids)
        per_host = {}
        for s in strong:
            for h in s.get("hosts") or []:
                if not str(h).startswith("+"):          # the "+N more" tail of a long list
                    per_host[h] = per_host.get(h, 0) + 1
        for h, n in sorted(per_host.items()):
            aid = host_ids.get(h, h)
            if n < 2 or aid in marked or h in blocked_h or aid in blocked_h or aid in done_h:
                continue
            auto = ir and n_auto < cap and not held and not review
            out.append(("set_host_status", {"host": aid, "status": "compromised"},
                        f"{n} strong evidence-linked steps on {h}; {why}", auto))
            n_auto += auto
            done_h.add(aid)
    return out


# --- a run -------------------------------------------------------------------------

def _evidence_text(case_id, g, story_n, step, findings, pictures=None) -> str:
    """What one evidence file says: the step, then per finding where its evidence is
    (Velociraptor run, flow, artifact, row), its key fields and its first raw rows.
    Passwords typed on command lines are hidden; every value is cut."""
    import json
    from . import it_questions, secret_args
    st = _store()
    lines = [f"Evidence -- {step.get('title') or 'story step'}",
             (f"Attack story {story_n} · step rated {step.get('belief_word') or '?'}" if story_n else
              "Outside the attack stories")
             + (f" · {step['tactic']}" if step.get("tactic") else ""),
             "Hosts: " + (", ".join(step.get("hosts") or []) or "-"),
             "Accounts: " + (", ".join(step.get("accounts") or []) or "-"),
             f"Time: {step.get('start') or '?'} to {step.get('end') or '?'}",
             f"Attached automatically by autopilot; linked to {len(findings)} Timeline event(s).", ""]
    no_rows = True
    for f in findings[:_EV_FINDINGS]:
        t = it_questions.technical(g, f)
        lines += [f"== {f.title}", f"   Time: {t.get('time')}   Host: {t.get('host') or '-'}"
                  + (f"   Technique: {', '.join(t['techniques'])}" if t.get("techniques") else "")]
        for src in t.get("sources") or []:
            lines.append("   Where: " + " · ".join(v for v in (src.get("run"), ("flow " + src["flow"]) if src.get("flow") else "",
                                                               src.get("artifact"), ("row " + src["row"]) if src.get("row") else "") if v))
        lines += [f"   {k}: {v}" for k, v in t.get("fields") or []]
        try:
            rows = st.get_evidence_rows(case_id, f.id, max_rows=_EV_ROWS) or []
        except Exception:                                # noqa: BLE001 -- the kept fields above still stand
            rows = []
        if pictures is not None and not pictures and rows:
            from .evidence_image import source_record
            record = source_record(f, t, rows)
            if record:
                pictures.append(record)
        for r in rows[:_EV_ROWS]:
            no_rows = False
            txt = secret_args.hide(json.dumps(r.get("row"), default=str, ensure_ascii=False))[0]
            lines.append(f"   Raw row ({r.get('artifact')} row {r.get('row_index')}): {txt[:1500]}")
        lines.append("")
    if len(findings) > _EV_FINDINGS:
        lines.append(f"... and {len(findings) - _EV_FINDINGS} more event(s) of the same step, linked as well.")
    if no_rows:
        lines.append("The raw rows are not on this appliance; above is what the analysis kept of them.")
    return "\n".join(lines) + "\n"


def _attach_evidence(case_id, d, stories, acted, *, decision="", by=None) -> int:
    """One evidence file per story step decided (by autopilot or a person), linked to every
    Timeline row of the step -- one file for the event, not one per row -- with a rendered
    picture of its source record when the raw rows are on the box. A step is attached once
    (details["autopilot_evidence"]); at most EVIDENCE_PER_RUN at a time. `decision` says what
    was decided and by whom ("attack (true positive), by ana"); rows of the decision that are
    in no story step get one file together (a lead, a row the lead agent named)."""
    import io
    import re as _re
    from . import case_files
    st = _store()
    done = set((d or {}).get("autopilot_evidence") or [])
    g = st.view_graph(case_id, d)
    by_id = {f.id: f for f in g.findings}
    new = []
    in_steps = {i for sty in (stories or {}).get("stories") or [] for s in sty.get("steps") or [] for i in s.get("finding_ids") or []}
    loose = sorted(i for i in acted if i in by_id and i not in in_steps)
    groups = list((stories or {}).get("stories") or [])
    if loose and decision:
        f0 = by_id[loose[0]]
        from . import render
        hosts = sorted({render._host_label(g, a) for i in loose for a in by_id[i].asset_ids or []})
        groups.append({"n": None, "steps": [{"finding_ids": loose, "title": f0.title, "start": f0.ts,
                                              "hosts": hosts[:5], "belief_word": ""}]})
    for sty in groups:
        for step in sty.get("steps") or []:
            ids = [i for i in step.get("finding_ids") or [] if i in acted and i in by_id]
            key = ",".join(sorted(ids))[:300]
            if not ids or key in done or key in new:
                continue
            title = str(step.get("title") or "step").rsplit(" on ", 1)[0][:120]
            hosts = ", ".join(step.get("hosts") or [])[:60]
            pictures = []
            text = _evidence_text(case_id, g, sty.get("n"), step, [by_id[i] for i in ids], pictures)
            res = case_files.add(
                case_id, io.BytesIO(text.encode()),
                "evidence-" + (_re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-")[:60] or "step") + ".txt",
                name=f"Evidence: {title}" + (f" on {hosts}" if hosts else ""),
                description=((f"Decided: {decision}. The evidence" if decision else "Attached by autopilot")
                             + (f" for attack story {sty.get('n')}" if sty.get("n") else " for rows outside the attack stories")
                             + ": where it is (Velociraptor run, flow, artifact, row), its key fields and raw rows."),
                source="other", source_other="Autopilot" if not by or by == USER else "Analyst",
                finding_ids=ids, added_by=by or USER)
            if res.get("error"):
                st.log_case_event(case_id, "Autopilot · evidence not attached", "warning", f"{title}: {res['error']}"[:300])
                continue
            # Only link the visual excerpt to its exact source finding.
            if pictures:
                try:
                    from .evidence_image import render_png
                    pic = pictures[0]
                    saved = case_files.add(
                        case_id, render_png(pic), "record-" + res["id"] + ".png",
                        name="Rendered record · " + title,
                        description=(f"Derived from run {pic['run']}, {pic['artifact']} row {pic['row']}. "
                                     f"Companion evidence {res['id']}. Selected fields only."),
                        finding_ids=[pic["id"]], source="other", source_other="Intact", added_by=by or USER)
                    if saved.get("error"):
                        raise ValueError(saved["error"])
                except Exception as exc:
                    st.log_case_event(case_id, "Evidence image unavailable", "warning", str(exc)[:200])
            new.append(key)
            if len(new) >= EVIDENCE_PER_RUN:
                break
        if len(new) >= EVIDENCE_PER_RUN:
            break
    if new:
        st._ws().mutate_run_details(case_id, lambda x: x.update(
            autopilot_evidence=list(dict.fromkeys(list(x.get("autopilot_evidence") or []) + new))[-2000:]))
        st.log_case_event(case_id, "Autopilot · evidence attached", "info",
                          f"{len(new)} evidence file(s), one per story step, each linked to its Timeline rows")
    return len(new)


def _brief(a) -> dict:
    return {k: a.get(k) for k in ("id", "action", "title", "why", "status", "created_at")}


def _host_ids(case_id, d) -> dict:
    """{label the stories show: asset id}; a label two hosts share is left out."""
    g = _store().view_graph(case_id, d, scoped=False)
    seen = {}
    for e in g.entities.values():
        if e.type == "asset":
            lab = e.label or e.id.split(":")[-1]           # correlate._host_label
            seen[lab] = None if lab in seen else e.id
    return {k: v for k, v in seen.items() if v}


def budget_near(case_id):
    """Why the lead agent must not run (the AI budget nearly spent), or None."""
    from services import llm_usage
    b = llm_usage.case_budget(case_id)
    if b is None:
        return None
    spent = llm_usage.case_spent(case_id)
    return f"AI budget nearly used (${spent:.2f} of ${b:.2f})" if spent >= b * BUDGET_NEAR else None


def _question(stories, applied) -> str:
    left = [f"- story {st.get('n')}: \"{s.get('title')}\" on {', '.join(s.get('hosts') or [])} ({s.get('belief_word')})"
            for st in stories.get("stories") or [] for s in st.get("steps") or []
            if s.get("belief_word") not in STRONG][:15]
    leads = [f"- lead: \"{s.get('title')}\" on {', '.join(s.get('hosts') or [])} ({s.get('belief_word')})"
             for s in (stories.get("leads") or [])[:10]]
    done = "\n".join(f"- {a['title']}" for a in applied) or "- nothing"
    return ("Autopilot pass. Already applied automatically:\n" + done + "\n\nStill open:\n"
            + ("\n".join(left + leads) or "- nothing rated below very likely") +
            "\n\nInvestigate what is open: which of these are attacker activity, what data is missing "
            "(read raw sources narrowly, or propose a collection), and which questions only the "
            "organisation can answer. Propose changes as cards; never say they are applied.")[:6000]


def _summary(out) -> str:
    lines = [f"**Autopilot** — applied {len(out['applied'])}, {len(out['cards'])} card(s) wait for you, "
             f"{len(out['questions'])} question(s) for the organisation."]
    lines += [f"- Applied: {a['title']}" for a in out["applied"]]
    if out.get("evidence"):
        lines.append(f"- Evidence attached to {out['evidence']} event(s) on the Timeline (📎), linked by story step")
    lines += [f"- Waiting: {a['title']}" for a in out["cards"]]
    lines += [f"- Skipped: {x}" for x in out["skipped"]]
    lines += [f"- Paused: {x}" for x in out["paused"]]
    return "\n".join(lines)


def _record(case_id, out, started) -> None:
    st = _store()
    rec = {"started_at": started, "finished_at": st._now_iso(),
           "applied": [a["id"] for a in out["applied"]], "cards": [a["id"] for a in out["cards"]],
           "paused": out["paused"], "questions": out["questions"], "summary": out["summary"],
           "lead_at": out.get("lead_at"),
           # the lead agent's written findings: no longer posted in the chat, and the Log
           # holding them is hidden in the simple view -- nobody saw them (review 2026-12-21)
           "answer": str(out.get("answer") or "")[:8000]}

    def _m(details):
        details["autopilot_runs"] = ((details.get("autopilot_runs") or []) + [rec])[-RUNS_KEPT:]
    st._ws().mutate_run_details(case_id, _m)
    st.log_case_event(case_id, "Autopilot · run", "info",
                      f"{len(out['applied'])} applied, {len(out['cards'])} card(s), {len(out['paused'])} pause(s)")


# Collection cards one pass may add: each is a question to the analyst, not a queue.
COLLECT_CARDS_MAX = 3
_OFFERED = ("collect_artifact", "containment_collect_memory")


def _collection_cards(case_id, d, stories, user) -> list:
    """What Velociraptor can still fetch for the stories (data_gaps "system": a host's event
    logs, its DNS lookups, the domain controller's Security log, its memory), each as a
    card the analyst approves -- never run by autopilot. Asking the organisation for a log
    Velociraptor can read was the wrong way round (QA, 2026-12-20). A collection proposed
    before, whatever became of it (a No included), is not proposed again."""
    from . import data_gaps
    done = {_collect_key(a.get("args") or {}) for a in actions.list_actions(d) if a.get("action") in _OFFERED}
    out = []
    for x in data_gaps.gaps(case_id, d, stories=stories).get("system") or []:
        how = x.get("how") or {}
        if how.get("action") not in _OFFERED or _collect_key(how["args"]) in done:
            continue
        if len(out) >= COLLECT_CARDS_MAX:
            break
        try:
            a = actions.propose(case_id, how["action"], how["args"], user=user, why=x.get("why") or "",
                                origin=ORIGIN, thread=chat_thread(d))
            out.append(_brief(a))
        except Exception:                                # noqa: BLE001 -- no client, no permission: no card
            continue
    return out


def _collect_key(args) -> tuple:
    return (args.get("artifact"), tuple(sorted(args.get("hosts") or [args.get("host") or ""])),
            str((args.get("parameters") or {}).get("EvtxGlob") or ""))


def _still_open(case_id, name, args):
    """args with what a person decided while this run was working left out, or None.
    The policy read the case at the start; computing the stories can take long enough
    for an analyst's verdict to land in between (review 2026-12-20)."""
    st = _store()
    d = st.get_case(case_id) or {}
    if name == "set_verdict_many":
        decided = {v.get("finding_id") for v in d.get("timeline_validations") or []} | \
                  {x.get("target") for x in d.get("dispositions") or []}
        ids = [f for f in args["finding_ids"] if f not in decided]
        return {**args, "finding_ids": ids} if ids else None
    if name == "set_host_status":
        return None if args["host"] in st.host_statuses(d) else args
    return args


def chat_thread(d) -> str:
    """The chat autopilot writes in: whoever switched it on, else the case owner."""
    a = (d or {}).get("autopilot") if isinstance((d or {}).get("autopilot"), dict) else {}
    by = str(a.get("by") or "")
    if by and by not in ("system", USER):
        return by
    return str((d or {}).get("created_by") or "") or ORIGIN


def _fold_old_thread(details, target) -> None:
    """The old "autopilot" tab's messages, moved into `target` once, in time order."""
    th = details.get("chat_threads") if isinstance(details.get("chat_threads"), dict) else None
    if not th or target == ORIGIN or ORIGIN not in th:
        return
    old = th.pop(ORIGIN) or []
    th[target] = sorted(list(th.get(target) or []) + list(old), key=lambda m: str((m or {}).get("ts") or ""))
    details["chat_threads"] = th


def _lead_due(d) -> bool:
    """The lead agent's last autopilot pass is over LEAD_INTERVAL_S old."""
    import datetime as _dt
    last = next((r.get("lead_at") for r in reversed((d or {}).get("autopilot_runs") or []) if r.get("lead_at")), None)
    if not last:
        return True
    try:
        at = lambda x: _dt.datetime.fromisoformat(str(x).replace("Z", "+00:00"))  # noqa: E731
        return (at(_store()._now_iso()) - at(last)).total_seconds() >= LEAD_INTERVAL_S
    except ValueError:
        return True


def run(case_id, *, user=USER, deep=None, budget_check=None, force=False) -> dict:
    """Apply the policy, then (optionally) let `deep(question)` -- the lead agent --
    propose cards for what is left. Never runs collections, so it needs no request.
    `force` (the analyst's Run) runs the lead agent even inside LEAD_INTERVAL_S."""
    st = _store()
    out = {"applied": [], "cards": [], "skipped": [], "paused": [], "questions": [], "summary": ""}
    d = st.get_case(case_id)
    if not d:
        out["paused"].append("case not found")
        return out
    if not enabled(d):
        out["paused"].append("autopilot is off for this case")
        out["summary"] = _summary(out)
        return out
    if str(d.get("case_status") or "").lower() == "closed":
        out["paused"].append("the case is closed")
        out["summary"] = _summary(out)
        return out
    with _RUN_LOCK:
        if case_id in _RUNNING:
            _AGAIN.add(case_id)                          # data that landed meanwhile gets its pass
            out["paused"].append("already running: another pass follows it")
            return out
        _RUNNING.add(case_id)
    started = st._now_iso()
    try:
        stories = st.case_stories(case_id, d) or {}
        big = {"rows": 0, "host": False}             # how much this run changed: a report card past it
        # the evidence goes into Evidence when a card is DECIDED (actions.decide ->
        # decision_evidence.file), by autopilot here or by a person in review
        for name, args, why, auto in policy_actions(d, stories, host_ids=_host_ids(case_id, d),
                                                    review=decisions(d) == REVIEW):
            args = _still_open(case_id, name, args)
            if args is None:
                continue
            try:
                a = actions.propose(case_id, name, args, user=user, why=why, origin=ORIGIN)
                if auto:
                    done = actions.decide(case_id, a["id"], "apply", user=user)
                    big["rows"] += len((done.get("args") or {}).get("finding_ids") or [])
                    big["host"] |= done.get("action") == "set_host_status"
                    out["applied"].append(_brief(done))
                else:
                    out["cards"].append(_brief(a))
            except Exception as e:                       # noqa: BLE001 -- one change, never the run
                out["skipped"].append(f"{name}: {e}"[:300])
        try:
            out["cards"] += _collection_cards(case_id, st.get_case(case_id) or d, stories, user)
        except Exception as e:                           # noqa: BLE001 -- a gap check never fails the run
            out["skipped"].append(f"collections: {type(e).__name__}: {e}"[:300])
        out["questions"] = [q.get("text") for s in stories.get("stories") or []
                            for q in s.get("questions") or [] if q.get("text")][:QUESTIONS_KEPT]
        # The lead agent is many model calls: not on every automatic fuse -- when the
        # analyst asks, when this pass changed something, or every LEAD_INTERVAL_S.
        if deep is None and force:
            out["paused"].append("No AI provider available. Evidence rules still ran.")
        elif deep and not enabled(st.get_case(case_id) or {}):
            out["paused"].append("autopilot was switched off during the run")
        elif deep and (force or out["applied"] or _lead_due(d)):
            why = (budget_check or budget_near)(case_id)
            if why:
                out["paused"].append(why)
            else:
                out["lead_at"] = st._now_iso()
                try:
                    res = deep(_question(stories, out["applied"])) or {}
                    if res.get("error"):
                        out["paused"].append(f"lead agent: {res['error']}"[:300])
                    out["answer"] = str(res.get("answer") or "")[:20000] if not res.get("error") else ""
                    out["cards"] += [_brief(p) for p in res.get("proposals") or [] if p.get("status") == "pending"]
                except Exception as e:                   # noqa: BLE001
                    out["paused"].append(f"lead agent failed: {type(e).__name__}: {e}"[:300])
        elif not force:
            # A rules-only pass keeps the last AI pause visible until the next attempt.
            out["paused"].extend((d.get("autopilot_runs") or [{}])[-1].get("paused") or [])
        if big["host"] or big["rows"] >= actions.REPORT_CHANGE_ROWS:
            rc = actions.suggest_report(case_id, "autopilot's changes", user=user, thread=chat_thread(d))
            if rc:
                out["cards"].append(_brief(rc))
        out["summary"] = _summary(out)
        _record(case_id, out, started)
        # The chat reads pending cards and questions directly. Background work
        # must not displace user conversations or fill the model context.
        if out.get("answer"):
            st.log_case_event(case_id, "Investigation findings", "info", out["answer"][:20000])
    finally:
        with _RUN_LOCK:
            _RUNNING.discard(case_id)
            again = case_id in _AGAIN
            _AGAIN.discard(case_id)
    if again:
        run(case_id, user=user, deep=deep, budget_check=budget_check)
    return out


def _lead_agent(case_id, user):
    """The lead agent as run()'s `deep`, or None when no model is configured (Case
    Analysis works without one: the policy still runs)."""
    from . import agents, llm_sim
    if not (llm_sim._use_real() or llm_sim._llm_available()):
        return None
    d = _store().get_case(case_id) or {}
    return lambda q: agents.deep_investigate(case_id, q, user=user, thread=chat_thread(d))


def start(case_id, user=USER, force=False) -> threading.Thread:
    """run() in a daemon thread, with the lead agent when a model is configured."""
    def _go():
        try:
            run(case_id, user=user, deep=_lead_agent(case_id, user), force=force)
        except Exception as e:                           # noqa: BLE001 -- a thread has no caller
            print(f"[AUTOPILOT] {case_id}: {type(e).__name__}: {e}", flush=True)
    t = threading.Thread(target=_go, name=f"autopilot-{case_id}", daemon=True)
    t.start()
    return t


def after_analysis(case_id) -> None:
    """There is (new) analysis to work: an automatic fuse, a Refusion, a first open. Autopilot
    works it (an enabled case), and the organisation's questions are offered (on or off)."""
    st = _store()
    for what, step in (("Autopilot not started", lambda: enabled(st.get_case(case_id) or {}) and start(case_id)),
                       ("Questions for the organisation not offered", lambda: offer_questions(case_id))):
        try:
            step()
        except Exception as e:                           # noqa: BLE001 -- never fails its caller
            try:
                st.log_case_event(case_id, what, "warning", f"{type(e).__name__}: {e}"[:200])
            except Exception:                            # noqa: BLE001
                print(f"[AUTOPILOT] {case_id}: {what}: {e}", flush=True)


_FIRST = set()                                           # cases given their first pass by this process


def first_pass(case_id, d) -> bool:
    """A case autopilot never worked gets its pass when it is opened. Autopilot only ran after
    new collection data landed, so an imported case, one made before it was always on, or one
    only ever fused by hand sat untouched: KESTREL, 2026-12-21, "I still don't see anything"."""
    if (d.get("autopilot_runs") or not enabled(d)
            or not ((d.get("graph_counts") or {}).get("entities") or d.get("fusion_graph"))):
        return False
    with _RUN_LOCK:
        if case_id in _FIRST or case_id in _RUNNING:
            return False
        _FIRST.add(case_id)
    threading.Thread(target=after_analysis, args=(case_id,), daemon=True, name=f"autopilot-first-{case_id}").start()
    return True


# --- the questions for the organisation, offered after an analysis ------------------

def _story_keys(stories) -> list:
    """One key per attack story: its findings. A new key is a new story."""
    return sorted({",".join(sorted({f for s in st.get("steps") or [] for f in s.get("finding_ids") or []}))[:400]
                   for st in (stories or {}).get("stories") or []} - {""})


def offer_questions(case_id) -> bool:
    """After the first full analysis, and again when a new attack story appears: note in
    the case Log that the questions for the organisation are ready (the chat toolbar's
    "Ask the organisation (N)" button downloads them), and for a new story suggest a new
    report. Nothing in the chat: it used to post a message with links, and the questionnaire
    is a file to download, not a story in the chat (QA, 2026-12-20). Only with a model,
    like the rest of the chat; offline the Timeline's button does the same."""
    from . import it_questions, llm_sim
    st = _store()
    d = st.get_case(case_id) or {}
    if not d or d.get("is_default") or d.get("is_system"):
        return False
    if not (llm_sim._use_real() or llm_sim._llm_available()):
        return False
    stories = st.case_stories(case_id, d) or {}
    keys = _story_keys(stories)
    prev = d.get("org_questions_offer") if isinstance(d.get("org_questions_offer"), dict) else None
    new = [k for k in keys if k not in set((prev or {}).get("stories") or [])]
    if prev is not None and not new:
        return False
    qs = it_questions.org_questions(case_id, d, st.view_graph(case_id, d), stories=stories)
    st._ws().mutate_run_details(case_id, lambda x: x.update(org_questions_offer={"stories": keys, "at": st._now_iso()}))
    if not qs:
        return False
    st.log_case_event(case_id, "Questions for the organisation · ready", "info",
                      f"{len(qs)} question(s) ({'first analysis' if prev is None else 'new attack story'}): "
                      "Ask the organisation in the chat downloads them")
    thread = chat_thread(d)
    if prev is not None:
        actions.suggest_report(case_id, "a new attack story", user=USER, thread=thread)
    return True


# --- what waits for the analyst ---------------------------------------------------

def running(case_id):
    with _RUN_LOCK:
        return case_id in _RUNNING


def waiting(d) -> dict:
    """One case: pending cards (any origin), the last run's questions and pauses."""
    cards = [_brief(a) for a in actions.list_actions(d, status="pending")]
    last = ((d or {}).get("autopilot_runs") or [{}])[-1]
    q = len(last.get("questions") or [])
    return {"cards": cards, "questions": q, "paused": list(last.get("paused") or []), "count": len(cards) + q}


def inbox(case_rows) -> list:
    """[{case_id, name, count, oldest}] over case rows (workflow_service runs of type
    "case") with something waiting, the longest-waiting first."""
    out = []
    for r in case_rows or []:
        if r.get("automation_type") != "case":
            continue
        d = r.get("details") or {}
        w = waiting(d)
        if not w["count"] and not w["paused"]:
            continue
        stamps = [c["created_at"] for c in w["cards"] if c.get("created_at")]
        if w["questions"] or w["paused"]:
            stamps.append((d.get("autopilot_runs") or [{}])[-1].get("finished_at"))
        out.append({"case_id": r.get("run_id") or r.get("id"), "paused": bool(w["paused"]), "name": d.get("name") or r.get("name"), "count": w["count"],
                    "oldest": min((s for s in stamps if s), default=None)})
    return sorted(out, key=lambda x: (x["oldest"] is None, x["oldest"] or "", -x["count"]))
