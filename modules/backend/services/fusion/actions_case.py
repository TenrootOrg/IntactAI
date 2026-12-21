"""Case actions for the case itself: details, branding, Configuration, Refusion,
Rescan (LLM), Regenerate report and the Steering draft (see actions.py).

Same contract as actions.ACTIONS: prepare -> (stored args, title, preview rows, undo
payload), apply -> result, revert -> result or ActionError. Each apply runs what the
button runs: the route itself (through actions._call_view) where part of the work
lives only in the route -- the edit-version claim that makes a colleague's open
Configuration rail say "changed by ..." instead of saving over the chat's change, the
Timesketch sketch rename that follows a case rename, the Refusion's background
thread -- and the store function the route calls otherwise.

STATE_NOW[name](d, args) is the undo payload as the case is NOW: actions.decide must
take it at apply time (a card can wait while a colleague changes the same settings),
as actions._state_now does for its own actions.

READ_TOOLS are the chat's bounded reads of the case's own state.
"""
from __future__ import annotations

import threading

from . import actions as _a
from . import keys

ActionError = _a.ActionError
BUSY = "a fuse is already running: try again when it finishes"
REPORT_BUSY = "a report is already being generated for this case: try again when it finishes"
LOG_MAX = 50
LIST_CAP = 20

# The values the Configuration rail and the report templates know
# (cases.html #cf-tlp, engagement/templates.audience_language_directive).
_TLP = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")
_AUDIENCES = ("technical", "executive", "both")
_LANGUAGES = ("en", "he")
# What a case with nothing set reads as (pdf.py's AMBER, the templates' both/en), so an
# Undo of a first-time setting puts back what the report used -- set_branding skips None.
_BRANDING_DEFAULT = {"customer_name": "", "tlp": "AMBER", "audience": "both", "language": "en"}
_CASE_FIELDS = ("name", "case_status", "case_owner", "case_description")


_METHOD = {"update_case": "PATCH"}           # the rest are POSTs


def _route(view_name, case_id, body) -> dict:
    """Run a Case Analysis route as the button posts it: its own checks apply, and the
    analyst's role is checked against the route's own rule (actions._may_call)."""
    from routes import case_routes
    view = getattr(case_routes, view_name)
    try:
        return _a._call_view(lambda: view(case_id), body, endpoint=f"case.{view_name}",
                             method=_METHOD.get(view_name, "POST"))
    except _a._store().FusionBusy:
        raise ActionError(BUSY) from None


def _bg(name, fn) -> None:
    """Start `fn` on a daemon thread, keeping the analyst's request for the case Log."""
    try:
        from flask import copy_current_request_context, has_request_context
        if has_request_context():
            fn = copy_current_request_context(fn)
    except ImportError:                       # no Flask (tests): nobody to attribute
        pass
    threading.Thread(target=fn, daemon=True, name=name).start()


def _model_on() -> bool:
    """Is an AI model configured and reachable (what fuse_case asks before narrating)?"""
    try:
        from . import llm_sim
        return bool(llm_sim._use_real())
    except Exception:                         # noqa: BLE001 -- a preview line, never a failure
        return False


def _spend(case_id) -> str:
    """'$1.23 of a $10.00 budget' -- what the case's AI calls cost so far."""
    from services import llm_usage
    cost = float(llm_usage.case_summary(case_id).get("cost_usd") or 0)
    budget = llm_usage.case_budget(case_id)
    if not budget:
        return f"${cost:.2f} (no budget set)"
    return f"${cost:.2f} of a ${budget:.2f} budget" + (" -- USED UP: model calls will be refused"
                                                       if cost >= budget else "")


def _cost_rows(case_id) -> list:
    return [("AI spend so far", "", _spend(case_id)),
            ("Billed", "", "the model calls are billed to this case")]


def _iso(v, what):
    if v not in (None, "") and keys.to_utc_dt(v) is None:
        raise ActionError(f"{what} must be ISO-8601, e.g. 2026-06-20T14:05")
    return v or None


def _cut(v, n=200) -> str:
    s = str(v if v is not None else "")
    return s if len(s) <= n else s[:n] + " …"


# --- case details (Case Management's edit form: PATCH /api/cases/<id>) -------------

def _case_now(d, k):
    return (d.get("name") or "") if k == "name" else _a._store().case_info(d).get(k, "")


def _now_case(d, a):
    return {"fields": {k: _case_now(d, k) for k in a["fields"]}}


def _prep_case(case_id, d, g, a):
    st = _a._store()
    fields = {}
    for k in _CASE_FIELDS:
        if a.get(k) is None:
            continue
        v = str(a[k]).strip()
        if k == "case_status":
            v = v.lower()
            if v not in st.CASE_STATUSES:
                raise ActionError(f"status must be one of: {', '.join(st.CASE_STATUSES)}")
        if k == "name":
            if not v:
                raise ActionError("the name cannot be empty")
            dup = st.duplicate_name_error(v, except_id=case_id)
            if dup:
                raise ActionError(dup)
        if v != _case_now(d, k):
            fields[k] = v
    if not fields:
        raise ActionError("nothing to change: give name, case_status, case_owner or case_description "
                          "with a new value")
    rows = [(k.replace("case_", "").capitalize(), _cut(_case_now(d, k)) or "none", _cut(v) or "none")
            for k, v in fields.items()]
    if "name" in fields:
        rows.append(("Timesketch", "", "the case's sketch is renamed too"))
    return {"fields": fields}, "Update case details: " + ", ".join(k.replace("case_", "") for k in fields), \
        rows, _now_case(d, {"fields": fields})


def _apply_case(case_id, a):
    return _route("update_case", case_id, a["fields"])


def _revert_case(case_id, a, undo):
    return _route("update_case", case_id, undo.get("fields") or {})


# --- report branding (POST /api/cases/<id>/branding; the logo stays a page upload) -

def _now_branding(d, a):
    return {"fields": {k: d.get(k) or _BRANDING_DEFAULT[k] for k in a["fields"]}}


def _prep_branding(case_id, d, g, a):
    fields = {}
    if a.get("customer_name") is not None:
        fields["customer_name"] = str(a["customer_name"]).strip()[:200]
    if a.get("tlp") is not None:
        t = str(a["tlp"]).strip().upper().removeprefix("TLP:")
        if t not in _TLP:
            raise ActionError(f"tlp must be one of: {', '.join(_TLP)}")
        fields["tlp"] = t
    if a.get("audience") is not None:
        au = str(a["audience"]).strip().lower()
        if au not in _AUDIENCES:
            raise ActionError(f"audience must be one of: {', '.join(_AUDIENCES)}")
        fields["audience"] = au
    if a.get("language") is not None:
        lg = str(a["language"]).strip().lower()
        if lg not in _LANGUAGES:
            raise ActionError(f"language must be one of: {', '.join(_LANGUAGES)}")
        fields["language"] = lg
    before = _now_branding(d, {"fields": fields})["fields"]
    fields = {k: v for k, v in fields.items() if v != before[k]}
    if not fields:
        raise ActionError("nothing to change: give customer_name, tlp, audience or language with a new value")
    rows = [(k.replace("_", " ").capitalize(), before[k] or "none", v or "none") for k, v in fields.items()]
    rows.append(("Takes effect", "", "when the report is next written"))
    return {"fields": fields}, "Report branding: " + ", ".join(fields), rows, {"fields": before}


def _apply_branding(case_id, a):
    return _a._store().set_branding(case_id, **a["fields"])


def _revert_branding(case_id, a, undo):
    return _a._store().set_branding(case_id, **(undo.get("fields") or {}))


# --- the Configuration rail's Save (POST /api/cases/<id>/config): no re-fuse -------
# Stored as what the analyst asked (hide these hosts, masking on ...), turned into the
# rail's cfg against the case as it is at Apply: a colleague's host untick made while
# the card waited is kept, as the rail itself keeps the hosts it did not touch.

def _cfg_from(d, a) -> dict:
    st, cfg = _a._store(), {}
    if "start" in a or "end" in a:
        cur = st.view_window(d) or {}            # what the rail shows: the one being edited
        cfg["time_window"] = {"start": a.get("start", cur.get("start")) or None,
                              "end": a.get("end", cur.get("end")) or None}
    if "min_severity" in a:
        cfg["min_severity"] = a["min_severity"]
    if "masking" in a:
        mk = d.get("masking") or {}             # the patterns and NER pass stay as they are
        cfg["masking"] = {"enabled": a["masking"], "patterns": list(mk.get("patterns") or []),
                          "ner": bool(mk.get("ner")) and a["masking"]}
    if "steering" in a:
        cfg["master_prompt"] = a["steering"]
    if a.get("hide_hosts") or a.get("show_hosts"):
        # As the rail: unticking hides a host in the timeframe on screen
        # (scope_hidden_hosts); ticking one back also takes it off the legacy
        # case-wide excluded_hosts, which only ever shrinks.
        show = {keys.norm_host(h) for h in a.get("show_hosts") or []}
        hidden = list(st.active_scope_hidden_hosts(d))
        seen = {keys.norm_host(h) for h in hidden}
        cfg["scope_hidden_hosts"] = [h for h in hidden if keys.norm_host(h) not in show] + \
            [h for h in a.get("hide_hosts") or [] if keys.norm_host(h) not in seen]
        excl = list(d.get("excluded_hosts") or [])
        if any(keys.norm_host(h) in show for h in excl):
            cfg["excluded_hosts"] = [h for h in excl if keys.norm_host(h) not in show]
    return cfg


def _cfg_prev(d, k):
    st = _a._store()
    return {"time_window": lambda: d.get("time_window") or {},
            "min_severity": lambda: d.get("min_severity") or "informational",
            "masking": lambda: d.get("masking") or {"enabled": False, "patterns": [], "ner": False},
            "master_prompt": lambda: d.get("master_prompt") or "",
            "scope_hidden_hosts": lambda: list(st.active_scope_hidden_hosts(d)),
            "excluded_hosts": lambda: list(d.get("excluded_hosts") or [])}[k]()


def _now_config(d, a):
    cfg = _cfg_from(d, a)
    # Posting the old window back pins it (time_window_auto False): revert puts the flag back.
    return {"cfg": {k: _cfg_prev(d, k) for k in cfg},
            "time_window_auto": _a._store()._window_is_auto(d) if "time_window" in cfg else None}


_CFG_LABELS = {"time_window": "Time window", "min_severity": "Severity floor", "masking": "Masking",
               "master_prompt": "Steering", "scope_hidden_hosts": "Hidden hosts (this timeframe)",
               "excluded_hosts": "Excluded hosts (whole case)"}


def _cfg_text(k, v) -> str:
    if k in ("scope_hidden_hosts", "excluded_hosts"):
        return (", ".join(v[:10]) + (f" +{len(v) - 10}" if len(v) > 10 else "")) if v else "none"
    if k == "master_prompt":
        return _cut(v, 600) or "none"            # the analyst reads the steering, not its length
    if k == "time_window":                       # what the rail shows, including an auto window
        return f"{(v or {}).get('start') or 'open'} … {(v or {}).get('end') or 'now'}"
    return _a._store()._fmt_cfg_val(k, v)


def _host_label(g, d, name) -> str:
    """A case host, or one hidden/excluded already (not in a graph fused after that)."""
    try:
        return _a._host(g, name)[1]
    except ActionError:
        want = keys.norm_host(str(name or ""))
        for h in list(d.get("excluded_hosts") or []) + list(_a._store().active_scope_hidden_hosts(d)):
            if keys.norm_host(h) == want:
                return h
        raise


def _prep_config(case_id, d, g, a):
    st, args = _a._store(), {}
    for k in ("start", "end"):
        if k in a:
            args[k] = _iso(a[k], k)
    if a.get("min_severity") is not None:
        sev = str(a["min_severity"]).strip().lower()
        if sev not in _a._SEVERITIES:
            raise ActionError("min_severity must be one of: " + ", ".join(_a._SEVERITIES))
        args["min_severity"] = sev
    # Masking and the Steering are the analyst's own, on the Configuration rail: the model
    # must not switch off the privacy guard, nor write the text every later report and chat
    # reads as "ground truth" (planted evidence can steer a proposal). Review 2026-12-20.
    for k, where in (("masking", "masking"), ("steering", "the Steering")):
        if a.get(k) is not None:
            raise ActionError(f"{where} is set by the analyst on the Configuration rail, not proposed")
    for k in ("hide_hosts", "show_hosts"):
        hs = a.get(k) or []
        hs = [hs] if isinstance(hs, str) else list(hs)[:50]
        if hs:
            args[k] = sorted({_host_label(g, d, h) for h in hs}, key=str.lower)
    if set(args.get("hide_hosts") or []) & set(args.get("show_hosts") or []):
        raise ActionError("a host cannot be both hidden and shown")
    cfg, prev = _cfg_from(d, args), _now_config(d, args)["cfg"]
    # "Before" is what the rail shows: an auto window reads as the activity span, not its wide bound.
    shown = dict(prev, **({"time_window": st.view_window(d) or {}} if "time_window" in cfg else {}))
    rows = [(_CFG_LABELS[k], _cfg_text(k, shown[k]), _cfg_text(k, v)) for k, v in cfg.items() if v != shown[k]]
    if not rows:
        raise ActionError("nothing to change: give start/end, min_severity or hide_hosts/show_hosts "
                          "with a new value")
    rows.append(("Takes effect", "", "on the next Refusion or Rescan (LLM) -- saving re-fuses nothing"))
    return args, "Configuration: " + ", ".join(r[0].lower() for r in rows[:-1]), rows, _now_config(d, args)


def _apply_config(case_id, a):
    return _route("save_config", case_id, _cfg_from(_a._store().get_case(case_id) or {}, a))


def _revert_config(case_id, a, undo):
    res = _route("save_config", case_id, undo.get("cfg") or {})
    if undo.get("time_window_auto"):
        _a._store()._merge_case_details(case_id, {"time_window_auto": True})
    return res


# --- Refusion / Rescan (LLM) / Regenerate report: started, never awaited ------------

def _not_undoable(what):
    def _revert(case_id, a, undo):
        raise ActionError(f"{what} cannot be undone: the previous report is kept in the report history")
    return _revert


def _prep_refusion(case_id, d, g, a):
    report = ("rewritten -- the AI model narrates it when one is reachable, as the Refusion button does (billed)"
              if _model_on() else "rewritten offline (no AI model is reachable)")
    return {}, "Refusion: re-correlate the case", [
        ("Re-correlate", "", "every run in the case, with the saved Configuration"),
        ("Report", "", report), ("Progress", "", "in the case Log")], {}


def _apply_refusion(case_id, a):
    # The route's own background path: its thread logs a busy or failed Refusion.
    return _route("rescan", case_id, {"trigger": "refusion", "background": True})


def _prep_rescan_llm(case_id, d, g, a):
    rows = [("Re-correlate", "", "every run in the case, with the saved Configuration"),
            ("Report", "", "regenerated with the AI model" if _model_on()
             else "no AI model is reachable: the report is written offline")]
    return {}, "Rescan (LLM): re-correlate and regenerate the report", rows + _cost_rows(case_id) + [
        ("Progress", "", "in the case Log; takes minutes")], {}


def _apply_rescan_llm(case_id, a):
    st = _a._store()
    if st.report_generation_active(st.get_case(case_id) or {}):
        raise ActionError(REPORT_BUSY)

    def _run():
        # What the Rescan (LLM) button does: re-fuse, then the AI report (cases.html doRescanLLM).
        try:
            st.rescan(case_id, {}, trigger=st.TRIGGER_MANUAL_RESCAN)
            st.regenerate_report_async(case_id, use_llm=True)
        except st.FusionBusy:
            st.log_case_event(case_id, "Rescan · already running", "info",
                              "a re-fuse of this case was already running; nothing was started")
        except st.ReportGenerationBusy:
            st.log_case_event(case_id, "Rescan · report already being generated", "info",
                              "re-fused; the report run already in progress writes the report")
        except Exception as e:                 # noqa: BLE001 -- a thread: say it in the Log
            st.log_case_event(case_id, "Rescan failed", "error", f"{type(e).__name__}: {e}"[:300])
    _bg(f"chat-rescan-{case_id}", _run)
    return {"status": "started"}


def _prep_report(case_id, d, g, a):
    use_llm = a.get("use_llm", True)
    if not isinstance(use_llm, bool):
        raise ActionError("use_llm must be true or false")
    args = {"use_llm": use_llm}
    rows = [("Report", "", ("rewritten by the AI model" if _model_on()
                            else "no AI model is reachable: written offline") if use_llm
             else "rewritten offline, no model call")]
    if a.get("audience") is not None:
        au = str(a["audience"]).strip().lower()
        if au not in _AUDIENCES:
            raise ActionError(f"audience must be one of: {', '.join(_AUDIENCES)}")
        args["audience"] = au
        rows.append(("Audience", d.get("audience") or "both", au))
    rows.append(("Previous report", "", "kept in the report history"))
    return args, "Regenerate the report" + (" with the AI model" if use_llm else " offline"), \
        rows + (_cost_rows(case_id) if use_llm else []), {}


def _apply_report(case_id, a):
    st = _a._store()
    try:
        if not a.get("use_llm"):                 # the route answers the offline path itself, at once
            res = st.regenerate_report(case_id, audience=a.get("audience"), use_llm=False)
        else:
            res = st.regenerate_report_async(case_id, audience=a.get("audience"), use_llm=True)
    except st.ReportGenerationBusy:
        raise ActionError(REPORT_BUSY) from None
    except st.FusionBusy:
        raise ActionError(BUSY) from None
    except ValueError as e:
        raise ActionError(str(e)) from None
    res = dict(res or {})
    md = res.pop("report_md", None)              # the report itself is not an action's result
    if md is not None:
        res["chars"] = len(md or "")
    return res


# --- Steering brief from the chat (POST /api/cases/<id>/synthesize) -----------------
# synthesize_master_prompt stores NOTHING on purpose: reports read the steering as
# ground truth and a model draft may echo attacker-written evidence. So the draft is
# made HERE, at proposal time, and the card shows it in full: Apply is the analyst
# saving a draft they have read, as the page's Save is.

def _now_steering(d, a):
    return {"text": d.get("master_prompt") or ""}


STEERING_MAX = 4000


def _prep_steering(case_id, d, g, a):
    # One draft waiting per case: each proposal is a billed call and the text differs
    # every time, so the duplicate check cannot collapse them (review 2026-12-20).
    if any(x.get("action") == "synthesize_steering" and x.get("status") == "pending"
           for x in d.get("case_actions") or []):
        raise ActionError("a Steering draft is already waiting for the analyst on a card")
    try:
        draft = (_a._store().synthesize_master_prompt(case_id) or "").strip()
    except ValueError as e:
        raise ActionError(str(e)) from None
    except Exception as e:                       # noqa: BLE001 -- LLM unavailable etc., as the route says
        raise ActionError(f"synthesis failed: {e}") from None
    if not draft:
        raise ActionError("synthesis returned nothing")
    before = d.get("master_prompt") or ""
    draft = draft[:STEERING_MAX]                 # what is stored is exactly what the card shows
    return {"text": draft}, "Steering brief from the chat", [
        ("Steering", _cut(before, 600) or "none", draft),
        ("Drafted by", "", "the AI model from the case chat (one billed call): read it before applying"),
        ("Takes effect", "", "on the next report")], {"text": before}


def _apply_steering(case_id, a):
    _a._store().set_master_prompt(case_id, a["text"])
    return {"chars": len(a["text"])}


def _revert_steering(case_id, a, undo):
    _a._store().set_master_prompt(case_id, undo.get("text") or "")
    return {"chars": len(undo.get("text") or "")}


ACTIONS = {
    "update_case": (_prep_case, _apply_case, _revert_case),
    "set_branding": (_prep_branding, _apply_branding, _revert_branding),
    "set_analysis_config": (_prep_config, _apply_config, _revert_config),
    "refusion": (_prep_refusion, _apply_refusion, _not_undoable("a Refusion")),
    "rescan_llm": (_prep_rescan_llm, _apply_rescan_llm, _not_undoable("a Rescan")),
    "regenerate_report": (_prep_report, _apply_report, _not_undoable("a report regeneration")),
    "synthesize_steering": (_prep_steering, _apply_steering, _revert_steering),
}

STATE_NOW = {
    "update_case": _now_case,
    "set_branding": _now_branding,
    "set_analysis_config": _now_config,
    "synthesize_steering": _now_steering,
}

SIGNATURES = {
    "update_case": '{"name":"...","case_status":"open|contained|closed","case_owner":"...","case_description":"..."}  (only what changes)',
    "set_branding": '{"customer_name":"...","tlp":"CLEAR|GREEN|AMBER|AMBER+STRICT|RED","audience":"technical|executive|both","language":"en|he"}',
    "set_analysis_config": '{"start":"<ISO>","end":"<ISO or empty = now>","min_severity":"informational|low|medium|high|critical","hide_hosts":["<host>"],"show_hosts":["<host>"]}  (saved, not re-fused; masking and the Steering stay with the analyst, on the rail)',
    "refusion": '{}  (re-correlate with the saved Configuration)',
    "rescan_llm": '{}  (re-correlate and regenerate the report with the AI model: billed)',
    "regenerate_report": '{"use_llm":true,"audience":"technical|executive|both"}',
    "synthesize_steering": '{}  (drafts the Steering brief from the chat: the card shows the draft)',
}


# --- read tools ---------------------------------------------------------------------

def _case(case_id) -> dict:
    d = _a._store().get_case(case_id)
    if not d:
        raise ActionError("case not found")
    return d


def case_info(case_id, args) -> dict:
    """Name, status, owner, mode, window, severity floor and counts of the case."""
    st = _a._store()
    d = _case(case_id)
    info = st.case_info(d)
    return {"name": d.get("name"), "case_status": info.get("case_status"), "case_owner": info.get("case_owner"),
            "case_description": _cut(info.get("case_description"), 500), "case_mode": info.get("case_mode"),
            "window": st.view_window(d), "min_severity": d.get("min_severity") or "informational",
            "masking": bool((d.get("masking") or {}).get("enabled")),
            "excluded_hosts": list(d.get("excluded_hosts") or [])[:LIST_CAP],
            "hidden_hosts": list(st.active_scope_hidden_hosts(d))[:LIST_CAP],
            "steering": _cut(d.get("master_prompt"), 500), "ai_budget_usd": info.get("ai_budget_usd"),
            "counts": st.graph_counts(case_id)}


def report_history(case_id, args) -> dict:
    """The reports kept for the case, newest first (at most LIST_CAP)."""
    from . import report_history as _rh
    rows = _rh.history(_case(case_id))
    return {"total": len(rows), "reports": [
        {"id": r["id"], "created": r.get("at"), "label": r.get("label"), "kind": r.get("kind"),
         "scope": r.get("scope_label") or "whole case", "chars": r.get("chars"), "by": r.get("by")}
        for r in rows[:LIST_CAP]]}


def ai_cost(case_id, args) -> dict:
    """What the case's AI calls cost and its budget (GET /api/cases/<id>/ai_cost)."""
    from services import llm_usage
    _case(case_id)
    out = llm_usage.case_summary(case_id)
    budget = llm_usage.case_budget(case_id)
    out.update(budget_usd=budget, used_pct=(round(100.0 * out["cost_usd"] / budget, 1) if budget else None),
               by_source=(out.get("by_source") or [])[:10], by_model=(out.get("by_model") or [])[:10])
    return out


def case_log(case_id, args) -> dict:
    """The last N (<= LOG_MAX) case Log entries, oldest first."""
    try:
        n = max(1, min(int((args or {}).get("n") or 20), LOG_MAX))
    except (TypeError, ValueError):
        n = 20
    _case(case_id)
    log = _a._store().get_case_log(case_id)
    return {"total": len(log), "entries": [
        {"ts": e.get("ts"), "action": e.get("action"), "status": e.get("status"),
         "detail": _cut(e.get("detail"), 300), "by": e.get("by")}
        for e in log[-n:] if isinstance(e, dict)]}


def stories(case_id, args) -> dict:
    """The attacker stories (story.py) as the Analysis tab shows them, compact: on a case of
    tens of thousands of findings these chains are where an investigation starts -- a
    search for a word cannot find what links the steps (a shared account, a new host)."""
    st = _a._store()
    d = st.get_case(case_id)
    if not d:
        raise ActionError("case not found")
    sp = st.case_stories(case_id, d) or {}
    n = max(1, min(int(args.get("max_steps") or 12), 25))

    def step(x):
        return {k: x.get(k) for k in ("start", "hosts", "title", "severity", "tactic", "belief_word",
                                      "accounts", "rare", "new", "odd_hours_for", "linked_because",
                                      "confirmed_by_you")} | {"finding_ids": (x.get("finding_ids") or [])[:5]}
    # every account of the story, not only of the steps shown: asked "which accounts are in
    # story 1", the chat named two of three from its first 12 of 21 steps (2026-12-20)
    out = [{"story": s.get("n"), "strength": s.get("strength"), "confidence": s.get("confidence"),
            "hosts": s.get("hosts"), "tactics": s.get("tactics"), "start": s.get("start"), "end": s.get("end"),
            "accounts": sorted({a for x in s.get("steps") or [] for a in x.get("accounts") or []})[:20],
            "evidence": (s.get("evidence") or [])[:8], "weakest": s.get("weakest"),
            "stands_out": (s.get("stands_out") or [])[:5], "questions": (s.get("questions") or [])[:5],
            "steps": [step(x) for x in (s.get("steps") or [])[:n]], "steps_total": len(s.get("steps") or [])}
           for s in (sp.get("stories") or [])[:3]]
    return {"mode": sp.get("mode"), "stories": out,
            "leads": [step(x) for x in (sp.get("leads") or [])[:10]], "leads_total": sp.get("leads_total"),
            "set_aside_as_routine": len(sp.get("routine_rules") or [])}


def risk(case_id, args) -> dict:
    """The Risk tab's host ranking with the reasons that drive each score, top N."""
    from . import render
    st = _a._store()
    d = st.get_case(case_id)
    if not d:
        raise ActionError("case not found")
    rows = render.risk_table(st.view_graph(case_id, d), window=st.view_window(d),
                             min_severity=d.get("min_severity") or "informational")
    n = max(1, min(int(args.get("limit") or 15), 50))
    return {"hosts": [{k: r.get(k) for k in ("host", "risk_score", "severity", "finding_count", "by_severity",
                                              "reasons", "analyst_status")} for r in rows[:n]],
            "total_hosts": len(rows)}


# --- what the model could not see (audit 2026-12-20) -----------------------------------
# The chat and the lead agent had no read of the case's cards, its report text, its runs,
# its attached files, autopilot or the questions for the organisation: "did my collection
# finish?", "what does section 3 say?", "you already proposed that and I said no" had no
# answer. Metadata only, bounded; the model's masking applies as to every read tool.
REPORT_CHARS = 8000


def case_actions(case_id, args) -> dict:
    """The case's cards: what waits, what was applied, rejected or undone, and by whom."""
    status = str((args or {}).get("status") or "").strip() or None
    acts = _a.list_actions(_case(case_id), status=status)
    return {"total": len(acts), "cards": [
        {"id": a.get("id"), "action": a.get("action"), "title": _cut(a.get("title"), 200),
         "status": a.get("status"), "origin": a.get("origin"), "proposed_by": a.get("proposed_by"),
         "decided_by": a.get("decided_by"), "created": a.get("created_at"), "why": _cut(a.get("why"), 200)}
        for a in acts[-40:]]}


def report(case_id, args) -> dict:
    """The current report's text, or the part under the heading that names `section`."""
    md = str(_case(case_id).get("report_md") or "")
    if not md:
        return {"report": "", "note": "the case has no report yet (regenerate_report makes one)"}
    sec = str((args or {}).get("section") or "").strip().lower()
    heads = [i for i, ln in enumerate(md.splitlines()) if ln.startswith("#")]
    if sec:
        lines = md.splitlines()
        at = next((i for i in heads if sec in lines[i].lower()), None)
        if at is None:
            return {"note": f"no heading names '{sec}'", "headings": [lines[i][:120] for i in heads][:60]}
        level = len(lines[at]) - len(lines[at].lstrip("#"))
        end = next((i for i in heads if i > at and len(lines[i]) - len(lines[i].lstrip("#")) <= level), len(lines))
        md = "\n".join(lines[at:end])
    return {"report": md[:REPORT_CHARS], "chars": len(md), "cut": len(md) > REPORT_CHARS,
            "headings": [md.splitlines()[i][:120] for i in heads][:60] if not sec else None}


def case_runs(case_id, args) -> dict:
    """The case's runs -- collections, hunts, memory, cloud scans, external logs, imports --
    with their state, so a collection proposed earlier can be followed to its end."""
    from services.workflow_service import get_automation_run
    st = _a._store()
    d = _case(case_id)
    out = []
    for rid in list(st._members_for_case(case_id, d))[-40:]:
        r = get_automation_run(rid, with_logs=False) or {}
        det = r.get("details") or {}
        out.append({"run_id": rid, "type": r.get("automation_type"), "name": _cut(r.get("name"), 120),
                    "status": r.get("status"), "created": r.get("created_at"), "finished": r.get("completed_at"),
                    "hosts": (det.get("hostnames") or det.get("hosts") or [])[:10] if isinstance(
                        det.get("hostnames") or det.get("hosts"), list) else None,
                    "error": _cut(r.get("error"), 200)})
    return {"total": len(out), "runs": out}


def case_files_list(case_id, args) -> dict:
    """The evidence attached to the case -- names, descriptions, hosts, times, linked rows and a
    log's parse state -- never the files themselves."""
    from . import case_files
    items = case_files.with_log_status(case_files.listing(_case(case_id)))
    keep = ("id", "name", "description", "file_name", "kind", "data_type", "host", "time", "source",
            "finding_title", "ai", "added_at", "added_by")
    return {"total": len(items), "files": [
        {**{k: x.get(k) for k in keep}, "description": _cut(x.get("description"), 300),
         "linked_rows": len(x.get("links") or []),
         "log": {k: (x.get("log") or {}).get(k) for k in ("status", "rows", "alerts", "first_ts", "last_ts", "error")}
         if x.get("log") else None}
        for x in items[:LIST_CAP * 2]]}


def autopilot_state(case_id, args) -> dict:
    """Autopilot: on or off, and what its last runs applied, carded and paused on."""
    d = _case(case_id)
    ap = d.get("autopilot") or {}
    return {"enabled": bool(ap.get("enabled")), "by": ap.get("by"), "runs": [
        {"started": r.get("started_at"), "finished": r.get("finished_at"), "applied": len(r.get("applied") or []),
         "cards": len(r.get("cards") or []), "paused": (r.get("paused") or [])[:3], "summary": _cut(r.get("summary"), 600)}
        for r in (d.get("autopilot_runs") or [])[-3:]]}


def org_questions(case_id, args) -> dict:
    """The questions only the organisation can answer (the questionnaire's), and whether a
    questionnaire went out and came back."""
    from . import it_questions
    st = _a._store()
    d = _case(case_id)
    qs = it_questions.org_questions(case_id, d, st.view_graph(case_id, d), stories=st.case_stories(case_id, d))
    ex = [x for x in d.get("it_question_exports") or [] if isinstance(x, dict)]
    return {"open": len(qs), "questions": [
        {"id": q.get("id"), "question": _cut(q.get("question") or q.get("text"), 300), "host": q.get("host"),
         "answer_kind": q.get("answer_kind"), "finding_ids": (q.get("finding_ids") or [])[:5]} for q in qs[:15]],
        "exports": [{"at": x.get("exported_at"), "by": x.get("by"), "questions": x.get("questions"),
                     "answered_at": x.get("answered_at") or x.get("imported_at")} for x in ex[-5:]]}


def org_reply(case_id, args) -> dict:
    """The organisation's reply pasted in the chat, matched to the open round: cards, never changes."""
    from . import questionnaire
    res = questionnaire.match_answers(case_id, str((args or {}).get("text") or "")[:12000],
                                      user=((_a._TURN.get() or {}).get("user") or "analyst"))
    return {"matched": res["matched"], "cards": [_cut(c.get("title"), 200) for c in res["cards"]],
            "not_known": [_cut(q, 200) for q in res["unknown"]][:10]}


READ_TOOLS = {
    "org_reply": (org_reply, '{"text":"<the reply>"} -> when the analyst pastes the organisation\'s reply (an e-mail '
                             'or message answering the questions sent to them): matches it to the open questions '
                             'and puts each answer on a card (Yes = known, No = true positive) for the analyst'),
    "case_actions": (case_actions, '{"status":"pending|applied|rejected|undone"} -> the case\'s cards (optional '
                                   'filter): action, title, status, who proposed and decided -- check it before '
                                   'proposing a change the analyst already rejected'),
    "report": (report, '{"section":"<words of a heading>"} -> the current report text (the part under that '
                       'heading, or the start plus its headings), at most 8000 chars'),
    "case_runs": (case_runs, '{} -> the case\'s runs (collections, hunts, memory, cloud scans, external logs) '
                             'with status, hosts and errors -- follow a collection to its end'),
    "case_files": (case_files_list, '{} -> the evidence attached to the case: name, description, host, time, '
                                    'linked rows and a log file\'s parse state (never the files\' content)'),
    "autopilot": (autopilot_state, '{} -> autopilot on/off and what its last 3 runs applied, carded and paused on'),
    "org_questions": (org_questions, '{} -> the open questions only the organisation can answer, and the '
                                     'questionnaires sent and answered'),
    "stories": (stories, '{"max_steps":12} -> the attacker stories: the most believable chains of steps '
                         '(host, rule, time, accounts, why linked) and the strongest leads -- START HERE on a big case'),
    "risk": (risk, '{"limit":15} -> hosts ranked by risk, with the reasons behind each score'),
    "case_info": (case_info, '{} -> name, status, owner, mode, window, severity floor, hosts hidden, counts'),
    "report_history": (report_history, '{} -> the reports kept for the case (id, created, scope), newest first, max 20'),
    "ai_cost": (ai_cost, '{} -> what the case\'s AI calls cost so far, and its budget'),
    "case_log": (case_log, '{"n":20} -> the last n case Log entries (max 50)'),
}
