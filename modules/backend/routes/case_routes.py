"""Case (entity-fusion) routes.

A Case groups module runs (memory/agentic/…), fuses them into one
cross-module + cross-host graph, and serves the 3-altitude report + chat.
The Case is a workflow row (automation_type='case') — see
services/fusion/store.py. Strictly additive; touches no existing pipeline.
"""

from __future__ import annotations

import os
import re

from flask import Blueprint, g as flask_g, jsonify, request, Response, send_file, session

from services.fusion import store, render
from services.fusion import case_files as _case_files
from services.fusion import report_history as _report_history
from services.fusion.schema import FusionGraph

case_bp = Blueprint("case", __name__)


def _caller_name():
    """Who did it, for records kept on the case (dispositions)."""
    from services import users
    return users.caller_name(session)


# ---- several analysts on one case (in memory: one backend process) -----------
# Who has the case open, and whose chat turn is running. Neither is worth a
# database write: both are about the last minute, and a restart empties them.
import threading
import time as _time
_LIVE_LOCK = threading.Lock()
_PRESENCE: dict = {}           # case_id -> {user: monotonic last seen}
_ASKING: dict = {}             # case_id -> {(thread, user): monotonic started}
PRESENCE_TTL_S = 60
# The longest a chat turn can honestly run: the model call's own timeout, three
# deep (tool calls fetch data between answers). A turn whose thread died without
# its finally is forgotten after this.
from services.agentic.constants import ONLINE_LLM_TIMEOUT_SECONDS as _LLM_T
ASKING_TTL_S = 3 * _LLM_T


def _seen(case_id, user) -> list:
    """Note `user` on the case and return who ELSE has it open (sorted)."""
    now = _time.monotonic()
    with _LIVE_LOCK:
        m = _PRESENCE.setdefault(case_id, {})
        if user and user != "system":
            m[user] = now
        for u in [u for u, t in m.items() if now - t > PRESENCE_TTL_S]:
            del m[u]
        return sorted(u for u in m if u != user)


def _asking_now(case_id) -> dict:
    """{thread: [users asking in it]} for the turns still running."""
    now, out = _time.monotonic(), {}
    with _LIVE_LOCK:
        m = _ASKING.get(case_id) or {}
        for k in [k for k, t in m.items() if now - t > ASKING_TTL_S]:
            del m[k]
        for (thread, user) in m:
            out.setdefault(thread, []).append(user)
    return out


def _chat_rights(d):
    """(me, may_ask, may_take_over): an Operator asks in their own chat; the case
    owner (who created it) and an Admin+ may also continue a colleague's."""
    from services import case_access, users
    me = _caller_name()
    row = case_access.caller_row(session)
    if case_access.sees_all(row):
        return me, True, True
    rank = users.rank(row.get("role"))
    may_ask = rank >= users.rank(users.OPERATOR)
    owner = bool(me) and str(d.get("created_by") or "").lower() == me.lower()
    return me, may_ask, may_ask and (owner or rank >= users.rank(users.ADMIN))


def _claim_edit(case_id, section, body):
    """(stamp, None) or (None, 409 reply): refuse a form saved over a newer version
    (store.claim_edit). Sets case_version itself, so the audit hook does not."""
    try:
        stamp = store.claim_edit(case_id, section, (body or {}).get("version"), by=_caller_name())
    except store.EditConflict as e:
        store.log_case_event(case_id, "Edit refused", "warning",
                             f"{section}: changed by {e.by or 'someone'} at {e.at or '?'} since "
                             f"this form was loaded — nothing overwritten; reload to see it", code=409)
        flask_g.case_logged = True
        return None, (jsonify({"error": "conflict", "section": section, "by": e.by, "at": e.at,
                               "hint": f"Changed by {e.by or 'someone'} — reload to see it"}), 409)
    flask_g.case_version_bumped = True
    return stamp, None


def _report_filename(d, ext):
    """A professional download name: 'IntactAI Incident Report - <Case> - <date>.<ext>'
    (the case/customer name sanitised to a filesystem-safe string)."""
    import re as _re
    from datetime import datetime, timezone
    base = (d.get("customer_name") or d.get("name") or "Case").strip()
    base = _re.sub(r"[^\w .-]", "", base).strip() or "Case"
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return f"IntactAI Incident Report - {base} - {date}.{ext}"

# At most one import and one export in flight at a time, system-wide. The backend
# is a single threaded process (app.run(threaded=True)), so module-level locks are
# global. Independent locks, so one import + one export may overlap.
import threading
_export_lock = threading.Lock()
_import_lock = threading.Lock()
_relevance_lock = threading.Lock()      # one decision-model relevance run at a time
_create_lock = threading.Lock()         # duplicate-name check + create, one at a time

_BOOTSTRAP_DONE = False


# ---- Case Analysis audit log --------------------------------------------------
# The Case has no per-action workflow row, so we record every state-changing
# request (and every error) against the case itself. Generic: any /api/cases/<id>/
# mutation or failure is captured without instrumenting each handler.
def _audit_case_id():
    p = (request.path or "").strip("/").split("/")
    if len(p) >= 4 and p[0] == "api" and p[1] == "cases":
        return p[2], "/".join(p[3:])
    return None, None


# friendly labels for the common case actions (the raw path is the fallback)
_STATE_LABEL = {"true_positive": "True Positive", "false_positive": "False Positive", "known": "Known",
                "pending": "Pending",
                # old codes, still accepted from older clients
                "real": "True Positive", "not_real": "False Positive", "known_it": "Known"}


def _audit_label(action):
    a = action.split("/")[0]
    if a == "timeline" and "validate" in action:
        return "Timeline status"
    if a == "timeline" and "event" in action:
        return "Delete timeline event" if request.method == "DELETE" else "Add timeline event"
    if a == "disposition":
        return "Disposition"
    if a == "chat":
        return "Clear chat" if request.method == "DELETE" else "Chat"
    if a == "report":
        return "Regenerate report"
    if a == "export":
        return "Export case"
    if a == "import":
        return "Import case"
    if a == "rescan":
        return "Rescan / re-fuse"
    if a in ("config", "hosts", "masking") or request.method in ("PUT", "PATCH"):
        return "Update configuration"
    if a == "fuse":
        return "Fuse"
    return f"{request.method} {action}"


def _safe_json(resp):
    try:
        return resp.get_json(silent=True) or {}
    except Exception:
        return {}


def _audit_detail(action, is_err, resp):
    """An explicit, human-readable description of what happened. Hardened: any
    failure to build the detail degrades to a short generic string, never raises."""
    try:
        a = action.split("/")[0]
        if is_err:
            # surface the real reason the action failed
            err = (_safe_json(resp).get("error") or "").strip()
            verb = _audit_label(action).lower()
            return f"{verb} failed — {err}" if err else f"{verb} failed ({resp.status_code})"

        b = request.get_json(silent=True) or {}
        if a == "timeline" and "validate" in action and isinstance(b.get("items"), list) and b["items"]:
            # A batch is ONE Log line: its rows by verdict, re-fused once (or why not).
            last = {}
            for x in b["items"]:
                if (x or {}).get("finding_id"):
                    last[x["finding_id"]] = x
            by = {}
            for x in last.values():
                by.setdefault(_STATE_LABEL.get(x.get("status"), x.get("status")), []).append(
                    str(x.get("title") or x.get("finding_id")))
            r = _safe_json(resp)
            groups = "; ".join(f'{lbl}{f" ({len(t)})" if len(t) > 1 else ""}: '
                               + ", ".join(f'"{x[:60]}"' for x in t[:4]) + (f", … {len(t) - 4} more" if len(t) > 4 else "")
                               for lbl, t in by.items())
            tail = (" — " + r["warning"]) if r.get("warning") else ("; re-fused once" if r.get("refused") else "")
            return f"saved {len(last)} verdict(s) together — {groups}{tail}"
        if a == "timeline" and "validate" in action and b.get("finding_id"):
            what = b.get("title") or b.get("finding_id")
            state = _STATE_LABEL.get(b.get("status"), b.get("status", "true_positive"))
            return f'marked "{what}" as {state}'
        if a == "timeline" and "event" in action:
            if request.method == "DELETE":
                return "removed a manual timeline event"
            return f'added manual event "{b.get("title", "")}"'.strip()
        if a == "disposition" and b.get("target"):
            return (f'{b.get("target")} → {b.get("verdict", "benign")} '
                    f'({b.get("attribution", "operator")})')
        if a == "chat" and request.method == "DELETE":
            return "conversation cleared"
        if a == "chat" and (b.get("question") or b.get("message")):
            # the answer itself is NOT stored here — just confirm it was answered
            q = (b.get("question") or b.get("message")).strip()
            ans = (_safe_json(resp).get("answer") or "").strip()
            outcome = "answered" if ans else "no answer produced"
            return f'{outcome} — "{q[:140]}"'
        if a == "report" and request.method == "POST":
            # 202 = the LLM path just STARTED on a background thread — logging
            # "report regenerated" here would claim it finished before the
            # first token was sent. The real completion (or failure) logs its
            # own line from inside regenerate_report(), seconds to minutes
            # later; this one only needs to mark that the click was received.
            if resp.status_code == 202:
                return "report generation started"
            if _safe_json(resp).get("status") == "offline":
                if _safe_json(resp).get("kept_ai_report"):
                    return "AI report kept — no AI model is reachable, and an offline report is not written over it"
                return "report written offline — no AI model is reachable from this appliance"
            return "report regenerated"
        if a == "rescan":
            return "configuration updated, case re-fused"
        if a in ("config", "hosts", "masking"):
            return "configuration saved"
        if a == "export":
            # The background run logs the real outcome (size, run count, the
            # file it produced); this line only marks when it was asked for.
            return "export started — building the bundle in the background"
        if a == "import":
            return action
        return ""
    except Exception:
        return ""


@case_bp.after_request
def _audit_case_activity(resp):
    try:
        cid, action = _audit_case_id()
        # skip the log's own reads/clears so polling doesn't self-fill the log
        if cid and action and action.split("/")[0] != "log":
            is_err = resp.status_code >= 400
            # A "busy" 409 (FusionBusy, ReportGenerationBusy, ...) is not a
            # failure — it means the case is already doing this, which is a
            # NORMAL collision (a double-click, two operators at once). Its own
            # handler already logs a friendly "deferred" line; recording it a
            # second time here as "X failed (409)" is what told an operator
            # this had broken when it was just still working.
            if resp.status_code == 409 and _safe_json(resp).get("busy"):
                return resp
            _bump_after(cid, action, resp)
            if getattr(flask_g, "case_logged", False):
                return resp                    # the handler already wrote this request's line
            if request.method in ("POST", "PUT", "DELETE", "PATCH") or is_err:
                store.log_case_event(cid, _audit_label(action),
                                     "error" if is_err else ("warning" if _safe_json(resp).get("warning") else "ok"),
                                     _audit_detail(action, is_err, resp),
                                     code=resp.status_code, detail_max=900)
    except Exception:
        pass
    return resp


# Writes that do not change what a colleague sees of the case: the chat has its own
# live poll, the log is not case data, an export or investigation only reads it.
_NO_VERSION_BUMP = ("chat", "log", "export", "investigate")


def _bump_after(cid, action, resp):
    """Every successful change to a case moves its version (GET .../version), so the
    other analysts' pages refresh, or say who changed it. One place, not one per route."""
    if (request.method in ("POST", "PUT", "DELETE", "PATCH") and resp.status_code < 400
            and action.split("/")[0] not in _NO_VERSION_BUMP
            and not getattr(flask_g, "case_version_bumped", False)):
        try:
            store.bump_case_version(cid, _caller_name())
        except Exception:                    # noqa: BLE001 — a refresh hint, never a failure
            pass


@case_bp.errorhandler(store.FusionBusy)
def _case_busy(e):
    """A fuse is already running for this case → 409, never 500.

    409 is the honest code: the request is well-formed, the case is simply busy,
    and retrying will work. It used to fall through to the generic handler below,
    which returned 500 AND wrote "crashed" into the case activity log — so a
    perfectly normal collision (two operators triaging at once, or a triage action
    landing while a Rescan is still running) read as a product fault.

    Registered on the same blueprint as the catch-all: Flask walks the exception's
    MRO and prefers the most specific registered class, so this wins.

    Note several callers persist BEFORE they fuse — set_disposition and
    decide_checklist_item both write their decision, then re-fuse. A 409 from
    those means the decision IS saved and only the graph is behind, which is why
    the message says "not lost" rather than implying the action failed.
    """
    try:
        cid, action = _audit_case_id()
        if cid and action:
            store.log_case_event(cid, _audit_label(action), "warning",
                                 f"{_audit_label(action).lower()} deferred — "
                                 f"a fuse is already running for this case", code=409)
    except Exception:
        pass
    return jsonify({"error": str(e), "busy": True,
                    "hint": "the case is re-fusing — your change is saved, "
                            "retry in a moment to see it applied"}), 409


@case_bp.errorhandler(Exception)
def _audit_case_exception(e):
    from werkzeug.exceptions import HTTPException
    try:
        cid, action = _audit_case_id()
        if cid and action and action.split("/")[0] != "log":
            store.log_case_event(cid, _audit_label(action), "error",
                                 f"{_audit_label(action).lower()} crashed — {str(e)[:280]}",
                                 code=getattr(e, "code", 500) or 500)
    except Exception:
        pass
    if isinstance(e, HTTPException):
        return e
    print(f"[CASE] unhandled error on {request.path}: {e}", flush=True)
    return jsonify({"error": str(e)}), 500


@case_bp.route("/api/cases/<case_id>/log", methods=["GET"])
def case_log(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "log": _case_files.case_log(d)})


@case_bp.route("/api/cases/<case_id>/log", methods=["DELETE"])
def case_log_clear(case_id):
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, **store.clear_case_log(case_id)})


@case_bp.before_app_request
def _bind_active_case():
    """Workspace model (runs app-wide via before_app_request, so it does NOT depend
    on editing the single-file-mounted app.py): the browser sends its active case as
    the X-Case-Id header on every /api request. Stash it on `g` so
    create_automation_run() tags new analysis runs and the list endpoints filter by
    workspace. Also does a one-time Default-case bootstrap + legacy backfill."""
    from flask import g, request
    g.case_id = (request.headers.get("X-Case-Id") or "").strip() or None

    global _BOOTSTRAP_DONE
    if not _BOOTSTRAP_DONE:
        _BOOTSTRAP_DONE = True
        try:
            from services import workflow_service as ws
            from services.file_storage_service import reassign_null_case
            default_id = store.ensure_default_case()
            system_id = store.ensure_system_case()
            n = reassign_null_case(default_id, list(ws.AGENTIC_TYPES))
            m = reassign_null_case(system_id, list(ws.SYSTEM_TYPES))
            try:
                # Timers are in memory: data that landed just before a restart would
                # otherwise wait for the NEXT run to arrive before fusing.
                from services.fusion import autofuse
                autofuse.catch_up()
            except Exception as _e:      # noqa: BLE001 — never break request one
                print(f"[AUTOFUSE] catch-up failed: {_e}", flush=True)
            try:
                # report_generating is a flag on the CASE, tracking a thread that
                # lived only in the previous process's memory — a restart mid-
                # generation (crash, deploy) leaves it stuck True forever with
                # nothing left running to ever clear it, which would permanently
                # block Regenerate on that case. Nothing can genuinely still be
                # "generating" the instant this process starts.
                for _r in (ws.get_all_automation_runs() or []):
                    if _r.get("automation_type") != store.CASE_TYPE:
                        continue
                    if (_r.get("details") or {}).get("report_generating"):
                        store._merge_case_details(_r["run_id"], {
                            "report_generating": False,
                            "report_generating_started_at": None,
                            # the phase and generation id die with the process too;
                            # leaving them made the next banner show a stale phase
                            "report_phase": None,
                            "report_phase_started_at": None,
                            "report_generation_id": None})
                        store.log_case_event(
                            _r["run_id"], "Report generation", "warning",
                            "interrupted by a backend restart — click Regenerate report to try again")
            except Exception as _e:      # noqa: BLE001 — never break request one
                print(f"[REPORT-GEN] stale-flag cleanup failed: {_e}", flush=True)
            if n or m:
                print(f"[CASES] backfilled {n} run(s) into Default, {m} into System",
                      flush=True)
        except Exception as e:
            print(f"[CASES] workspace bootstrap failed: {e}", flush=True)


def _velo_org_error(d, case_id=None):
    """Why d's velo_org cannot be saved, or None. An org Velociraptor does not
    have would fail every query of the case; when Velociraptor cannot be asked,
    only the id's form is checked."""
    if "velo_org" not in d:
        return None
    from services import velo_org
    raw = str(d.get("velo_org") or "").strip()
    org = velo_org.clean(raw)
    if raw in ("", "root"):
        return None
    if not org:
        return "not a valid Velociraptor org id"
    from services import case_access
    me = case_access.caller_row(session)
    # A restricted case keeps its org to itself: another case in it would
    # hand that case's Velociraptor data to everyone who sees the other one.
    owners = {cid for cid, r in case_access.restricted_cases().items()
              if velo_org.clean(r["org"]) == org and cid != case_id}
    if owners:
        if not all(case_access.can_see(cid, me) for cid in owners):
            return f"Velociraptor has no org '{org}'"   # as if missing: no oracle for hidden cases
        return f"org '{org}' belongs to a restricted case; give this case an org of its own"
    if case_id and case_id in case_access.restricted_cases() and case_access.org_in_use(org, case_id):
        return f"org '{org}' is used by other cases; a restricted case needs an org of its own"
    try:
        from services.velociraptor_clients import org_list
        known = {o for o, _ in org_list()}
    except Exception:
        return None
    return None if org in known else f"Velociraptor has no org '{org}'"


def _visible_runs(run_ids):
    """The run ids the caller may see: a run of a restricted case must not be
    pulled into another case by naming its id (quick case, member_run_ids)."""
    from services import case_access
    from services import workflow_service as ws
    me = case_access.caller_row(session)
    hidden = case_access.hidden_case_ids(me)
    if not hidden:
        return list(run_ids)
    return [r for r in run_ids if case_access.run_visible(ws.get_automation_run(r) or {}, me, hidden)]


# ---- restricted cases (services/case_access.py) -------------------------------
@case_bp.route("/api/cases/<case_id>/access", methods=["GET"])
def get_case_access(case_id):
    """The case's restriction and the users the picker offers (enabled users,
    name and role label only: GET /api/users is Admin-only). A caller who may
    not change it gets only the people already on it: the whole list was every
    account and its role, to anyone who could open a case (QA G-035)."""
    from services import case_access, users
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    may = case_access.may_change(case_id, case_access.caller_row(session))
    on_it = set(d.get("allowed_users") or []) | {d.get("created_by")}
    people = [{"username": u["username"], "role": u["role"], "role_label": users.ROLE_LABELS.get(u["role"], u["role"])}
              for u in users.list_all() if u["enabled"] and (may or u["username"] in on_it)]
    return jsonify({"case_id": case_id, "restricted": d.get("restricted") is True,
                    "allowed_users": sorted(d.get("allowed_users") or []),
                    "created_by": d.get("created_by"), "velo_org": store.case_info(d)["velo_org"],
                    "may_change": may, "users": people})


@case_bp.route("/api/cases/<case_id>/access", methods=["PUT"])
def set_case_access(case_id):
    """Body {restricted: bool, allowed_users: [name, ...]}. Who may: see
    case_access.may_change (creator, someone on its list, or Admin+)."""
    from services import auth_service, case_access
    me = case_access.caller_row(session)
    if not case_access.may_change(case_id, me):
        return jsonify({"error": "forbidden", "message": "Only the case's creator, someone on its "
                        "list, or an Admin may change who sees it."}), 403
    b = request.get_json(silent=True) or {}
    res = case_access.set_access(case_id, b.get("restricted") is True, b.get("allowed_users") or [], me)
    if res.get("error"):
        return jsonify(res), (404 if res["error"] == "case not found" else 400)
    if res["changed"]:
        auth_service.audit("case_access", request, username_value=(me or {}).get("username") or "system",
                           case_id=case_id, restricted=res["restricted"], allowed_users=res["allowed_users"])
    return jsonify(res)


@case_bp.route("/api/cases", methods=["POST"])
def create_case():
    d = request.get_json(silent=True) or {}
    # Capped like a rename (update_case_info): a 300-char name sent to the API
    # pushed the card's edit/Export/delete buttons out of reach (QA F-010).
    name = (d.get("name") or "").strip()[:100].strip()
    if not name:
        return jsonify({"error": "name is required"}), 400
    bad_org = _velo_org_error(d)
    if bad_org:
        return jsonify({"error": bad_org}), 400
    if d.get("collect_from") and not store._is_date(str(d["collect_from"]).strip()[:10]):
        return jsonify({"error": "Collect from must be a date (YYYY-MM-DD)"}), 400
    # Asked for at creation (the New Case pop-up): owner and an optional
    # description. A new case is always Open; its status is changed by editing it.
    info = {k: d[k] for k in ("case_owner", "case_description", "velo_org", "case_mode", "collect_from") if d.get(k)}
    tw = d.get("time_window") or {}
    from services import case_access
    me = case_access.caller_row(session)
    # The name check and the create under one lock: a double-click on Create sent
    # two POSTs that both passed the check and made two identical cases (QA F-008).
    with _create_lock:
        dup = store.duplicate_name_error(name)
        if dup:
            return jsonify({"error": dup, "duplicate": True}), 409
        rid = store.create_case(
            name, time_window={"start": tw.get("start"), "end": tw.get("end")} if tw else {},
            initial_access=d.get("initial_access_estimate") or d.get("initial_access"),
            min_severity=(d.get("min_severity") or "medium"),
            member_run_ids=_visible_runs(d.get("member_run_ids") or []),
            created_by=(me or {}).get("username") or None)
    if info:
        store.update_case_info(rid, info)
    # The New Case dialog's "Auto report" box. Unset (an API caller) keeps the
    # default, ON; unticked, the first collection that lands does not spend a
    # model run on its own (QA E-005, owner decision 5).
    if d.get("auto_report") is False:
        store.set_analysis_config(rid, {"auto_report": False})
    return jsonify({"case_id": rid, "status": "created"})


@case_bp.route("/api/cases", methods=["GET"])
def list_cases():
    from services import workflow_service as ws
    from services import llm_usage, case_access
    spent = llm_usage.costs_by_case()
    runs = ws.get_all_automation_runs() if hasattr(ws, "get_all_automation_runs") else []
    hidden = case_access.hidden_case_ids(case_access.caller_row(session))
    # Member counts from the rows already loaded: one get_automation_runs_by_case
    # per case (every run and its logs, again) made this list 3-12 s under load
    # (QA F-031). Same count: by_case reads the SQLite case_id column, and only
    # SQLite rows carry it (ES-only rows are not case-scoped).
    from collections import Counter
    tagged = Counter(r.get("case_id") for r in runs if r.get("case_id"))
    cases = []
    for r in runs:
        if r.get("automation_type") != store.CASE_TYPE or r.get("run_id") in hidden:
            continue
        det = r.get("details") or {}
        cid = r.get("run_id")
        is_default = bool(det.get("is_default") or det.get("name") == store.DEFAULT_CASE_NAME)
        is_system = bool(det.get("is_system") or det.get("name") == store.SYSTEM_CASE_NAME)
        if is_system:
            # System is no longer a selectable case/workspace — it's dropped from the
            # case list + workspace picker. Its run history is served separately by
            # GET /api/system/actions (Settings → Actions). Attribution/redirect for
            # system runs still uses the internal System case_id (unchanged).
            continue
        # member count = runs tagged to this workspace (+ legacy explicit members)
        cases.append({"case_id": cid, "name": det.get("name"),
                      "status": r.get("status"), "is_default": is_default,
                      "is_system": is_system, "builtin": is_default or is_system,
                      "members": tagged.get(cid, 0) or len(det.get("member_run_ids") or []),
                      "created_at": r.get("created_at"), "ai_cost_usd": spent.get(cid, 0.0),
                      "restricted": det.get("restricted") is True,
                      # the details form sends it back with its save (claim_edit)
                      "details_version": ((det.get("edit_versions") or {}).get("details") or {}).get("v", 0),
                      **store.case_info(det)})
    # Default first, then System, then newest-first among the rest (stable passes)
    cases.sort(key=lambda c: c.get("created_at") or "", reverse=True)
    cases.sort(key=lambda c: (not c["is_default"], not c["is_system"]))
    return jsonify({"cases": cases})


@case_bp.route("/api/cases/runs", methods=["GET"])
def attachable_runs():
    """Module runs in the active workspace (the X-Case-Id header scopes this)."""
    from flask import g
    from services import workflow_service as ws
    from services import case_access
    case_id = getattr(g, "case_id", None)
    if case_id:
        runs = ws.get_automation_runs_by_case(case_id)
    else:
        runs = ws.get_all_automation_runs() if hasattr(ws, "get_all_automation_runs") else []
    me = case_access.caller_row(session)
    hidden = case_access.hidden_case_ids(me)
    out = []
    for r in runs:
        if not case_access.run_visible(r, me, hidden):
            continue
        if r.get("automation_type") in ("memory", "velociraptor_collection", "timesketch",
                                        "aws_scan", "azure_scan"):
            d = r.get("details") or {}
            host = d.get("client_name") or d.get("account") or d.get("account_id") \
                or d.get("tenant_id")
            if not host:
                hn = d.get("hostnames")
                if isinstance(hn, dict):
                    host = ", ".join(str(v) for v in hn.values()) or None
                elif isinstance(hn, list):
                    host = ", ".join(str(v) for v in hn) or None
            out.append({"run_id": r.get("run_id"), "type": r.get("automation_type"),
                        "status": r.get("status"), "host": host,
                        "evidence_id": d.get("evidence_id"), "created_at": r.get("created_at")})
    out.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return jsonify({"runs": out[:200]})


def _llm_enabled() -> bool:
    try:
        from services.agentic.analyzers import is_llm_configured
        from services.memory.pipeline import _llm_config_from_runtime
        return is_llm_configured(_llm_config_from_runtime())
    except Exception:
        return False


def _autopilot_decisions(d):
    from services.fusion import autopilot
    return autopilot.decisions(d)


@case_bp.route("/api/cases/<case_id>", methods=["GET"])
def get_case(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    # Loading is FAST: show the cached graph as-is, no auto re-fuse (re-fusing a
    # large case on every open is slow). Surface two independent staleness signals
    # so the UI can offer the right action:
    #   data_stale   -> new runs not yet in the graph  -> Refusion (data, no LLM)
    #   report_stale -> new runs not in the report/chat -> Rescan (LLM)
    data_stale = store.stale_member_runs(case_id, d)
    report_stale = store.report_behind_runs(case_id, d)   # per scope, not per run
    try:                                       # a case autopilot never worked gets its pass now
        from services.fusion import autopilot as _ap
        _ap.first_pass(case_id, d)
    except Exception as e:                     # noqa: BLE001 -- opening a case never fails on it
        print(f"[AUTOPILOT] first pass on {case_id}: {type(e).__name__}: {e}", flush=True)
    return jsonify({"case_id": case_id, "name": d.get("name"),
                    # several analysts at once: who is asking, what changed last
                    # and by whom, who else has the case open (the page polls this)
                    **_live_fields(case_id, d),
                    "time_window": d.get("time_window"),
                    "autopilot_decisions": _autopilot_decisions(d),
                    # The window every tab actually narrows to: the selected scope's,
                    # or — for a case whose window the operator never chose — the
                    # detected-activity span, so a one-minute attack reads as a
                    # one-minute window instead of the wide default. The bound
                    # (time_window) stays wide so a re-fuse never drops late data.
                    "effective_window": store.view_window(d),
                    "activity_window": d.get("activity_window"),
                    "time_window_auto": store._window_is_auto(d),
                    "initial_access_estimate": d.get("initial_access_estimate"),
                    "min_severity": d.get("min_severity"),
                    "member_run_ids": d.get("member_run_ids") or [],
                    "has_graph": bool((d.get("graph_counts") or {}).get("entities")
                                      or d.get("fusion_graph")),
                    "is_default": bool(d.get("is_default")
                                       or d.get("name") == store.DEFAULT_CASE_NAME),
                    "is_system": bool(d.get("is_system")
                                      or d.get("name") == store.SYSTEM_CASE_NAME),
                    **store.case_info(d),
                    "case_files": _case_files.with_log_status(_case_files.listing(d)),
                    "model_window": _model_window(),
                    "include_evidence": _case_files.included(d),
                    # the SELECTED scope's reports only: each scope has its own
                    "report_history": _report_history.history(d, scope=store._active_scope_id(d)),
                    "masking": d.get("masking") or {"enabled": False, "patterns": []},
                    "included_run_ids": d.get("included_run_ids"),
                    # null-guarded for cases created before these existed
                    "dispositions": d.get("dispositions") or [],
                    "token_ab": d.get("token_ab") or {},
                    # The stat bar follows the SELECTED scope (the whole case when
                    # none is selected), so the header never describes a different
                    # slice from the tabs under it.
                    "counts": store.scope_counts(case_id, d),
                    # Saved windows this case can be read through. Ids, labels and
                    # windows only — a scope's report and chat never ride here.
                    "scopes": store.scopes_for_payload(d, store.scope_host_counts(case_id, d)),
                    "active_scope": store._active_scope_id(d),
                    # an offline result that was NOT written over the AI report (store._keep_ai_report)
                    "report_ai_kept": d.get("report_ai_kept"),
                    # entity-cap textbox + module picker (velociraptor default;
                    # memory optional; timesketch/cve/cloud disabled for now)
                    # Single entity knob: sizes the stored graph AND the LLM payload.
                    "max_entities": d.get("max_entities") or store.DEFAULT_MAX_ENTITIES,
                    # Identity rows in the LLM payload — a CEILING inside the Entity
                    # limit above (min(this, max_entities)), so a large value here can
                    # never let identities escape the same context-safe budget. None =
                    # tied to the Entity limit with no separate action needed.
                    "max_identities": d.get("max_identities"),
                    "ai_budget_usd": d.get("ai_budget_usd"),   # services/llm_usage.py (also in case_info)
                    "case_mode": store._mode.of(d),            # IR or Threat Hunting (also in case_info)
                    # LOCKED to the model max: no per-case output cap any more.
                    # Kept in the response for API compatibility (None = model max).
                    "llm_max_output_tokens": None,
                    # Fold newly-landed runs into the graph automatically, after the
                    # case goes quiet. Default ON, absent included — same reasoning as
                    # above. It never calls the model and never redraws the view; the
                    # narrative still waits for an explicit Rescan.
                    "auto_fuse": bool(d.get("auto_fuse", True)),
                    # Re-narrate by itself when new data lands. OFF unless the
                    # operator ticks it: rebuilding the graph is free and happens
                    # anyway, writing the report costs tokens and minutes, so it
                    # waits to be asked for. The case says it is behind meanwhile.
                    "auto_report": d.get("auto_report") is not False,
                    # Exactly which runs the STORED graph was built from. The case
                    # view snapshots this at render time and the staleness poll
                    # compares against it, which is how "new runs arrived" is told
                    # apart from "a background fuse already folded them in".
                    "fused_run_ids": list(d.get("fused_run_ids") or []),
                    # LOCKED ON: the LLM payload is always sized from the selected
                    # model's REAL context window, never the static ~128k-model
                    # constant. Kept in the response for API compatibility.
                    "llm_use_full_context": True,
                    # LOCKED ON: chat always sends the FULL graph every message
                    # (host-resolution mode is too robotic). UI shows it fixed.
                    "chat_send_full_context": True,
                    # LOCKED to explicit: real cmdline / path / hash per finding.
                    "report_detail": "explicit",
                    # estimated USD cost of one Rescan (LLM) with the configured model.
                    "cost_estimate": store.estimate_rescan_cost(d),
                    "fusion_modules": store.normalize_modules(d.get("fusion_modules")),
                    "modules_catalog": store.fusion_modules_catalog(),
                    "modules_with_runs": store.modules_with_runs(case_id, d),
                    # Staleness split: data (new runs not in the graph) drives the
                    # Refusion hint; report (new runs not in the narrative) drives
                    # the Rescan (LLM) hint. Neither auto-runs on load.
                    "data_stale": len(data_stale),
                    "report_stale": len(report_stale),
                    "stale_run_ids": data_stale or report_stale,
                    # report_dirty: triage/disposition re-fuses changed the data but left
                    # the report frozen — so the report may not reflect recent changes.
                    "report_dirty": bool(d.get("report_dirty")),
                    # Written by an earlier fusion engine: its findings and counts no
                    # longer match the case (e.g. before the episode Timeline).
                    "report_engine_behind": _report_engine_behind(d),
                    # the FINDINGS were built by other (older) rules than today's:
                    # "refuse" (a Refusion rebuilds them) or "frozen" (a graph-only copy)
                    "rules_behind": store.rules_behind(d),
                    "report_findings_then": (d.get("report_counts") or {}).get("findings"),
                    "findings_now": (d.get("graph_counts") or {}).get("findings"),
                    # Saved settings (window, severity, hosts, modules) the fused data
                    # was not built under: they apply at the next Refusion.
                    "refusion_needed": store.refusion_needed(d),
                    # Which AI settings wrote the current report, and when. The
                    # Analysis tab compares it with the settings now (llm_status's
                    # config_id) to decide whether a template is worth one
                    # automatic regeneration.
                    "report_config_id": d.get("report_config_id"),
                    "report_written_at": d.get("report_written_at"),
                    # When the graph was last rebuilt. Changes on EVERY completed
                    # fuse — the open case polls it and refreshes itself, so a fuse
                    # started anywhere (this browser, another operator, an automatic
                    # one after new data landed) reaches the screen without a reload.
                    "fused_at": d.get("fused_at"),
                    "is_stale": bool(data_stale or report_stale or d.get("report_dirty")),
                    # WHY the report is (or is not) narrated, in the operator's
                    # terms. The Analysis tab shows this instead of leaving them to
                    # guess: "air-gap is ticked", "no model", "no API key" and "no
                    # route to the provider" all produce the same deterministic
                    # report but need completely different actions.
                    "llm_status": _llm_status_for(d),
                    "llm_enabled": _llm_enabled(),
                    # An LLM-narrated report can run for several minutes across
                    # two sequential calls — the frontend polls this to know
                    # when to stop showing "generating…" and refresh on its own.
                    "report_generating": store.report_generation_active(d),
                    # who clicked Regenerate: colleagues see "being generated by X"
                    "report_generating_by": (d.get("report_generating_by")
                                             if store.report_generation_active(d) else None),
                    # WHICH call is in flight. "advisory" means the narrative is
                    # already written and readable -- the page can say so, and
                    # refresh the body, instead of showing one undifferentiated
                    # spinner across two calls that can each take minutes.
                    "report_phase": d.get("report_phase"),
                    "report_phase_started_at": d.get("report_phase_started_at"),
                    "report_generating_started_at": d.get("report_generating_started_at"),
                    # Elapsed is computed HERE so the banner does not depend on
                    # the viewer's clock (see store.seconds_since).
                    "report_generating_elapsed_s": store.seconds_since(d.get("report_generating_started_at")),
                    "report_phase_elapsed_s": store.seconds_since(d.get("report_phase_started_at"))})


def _live_fields(case_id, d) -> dict:
    me = _caller_name()
    return {"me": me, "here": _seen(case_id, me),
            "case_version": d.get("case_version") or {"v": 0},
            # each case form's version (case details, configuration, one evidence
            # item): the form sends back the one it loaded (store.claim_edit)
            "edit_versions": d.get("edit_versions") or {},
            "master_prompt_by": d.get("master_prompt_by"), "master_prompt_at": d.get("master_prompt_at")}


@case_bp.route("/api/cases/<case_id>/version", methods=["GET"])
def case_version(case_id):
    """Cheap: has the case changed since the page loaded it, and who did it; who
    else has it open. Restricted cases: the blueprint-wide case_access gate."""
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, **_live_fields(case_id, d),
                    "report_generating_by": (d.get("report_generating_by")
                                             if store.report_generation_active(d) else None)})


def _llm_status_for(d):
    """Never let a status probe break the case view — it is a hint, not the data.
    Config plus the last live answer for it (no call made): the Analysis tab
    acts on this at once instead of waiting for its own ~10s probe."""
    try:
        from services.fusion import llm_sim
        return llm_sim.llm_status_known()
    except Exception:                       # noqa: BLE001
        return {"available": True, "code": "ok", "reason": "", "fix": ""}


@case_bp.route("/api/cases/<case_id>/risk", methods=["GET"])
def get_case_risk(case_id):
    """Per-endpoint identity-risk table — 'which clients to focus on first + why'.
    Read-only: derived deterministically from the case's already-fused graph
    (no re-fuse, no LLM). Each row = host, risk score, severity, finding tally,
    the concrete reasons driving the score, module coverage, and next action."""
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    g = store.view_graph(case_id, d)        # excluded hosts are out of every view
    rows = render.risk_table(g, window=store.view_window(d),
                             min_severity=d.get("min_severity") or "informational")
    # The analyst's host status, and Velociraptor's own quarantine (read-only).
    import re as _re
    statuses, isolated = store.host_statuses(d), store.velociraptor_isolated()
    for r in rows:
        r["host_status"] = statuses.get(r.get("client_id") or "", "")
        m = _re.search(r"C\.[0-9a-fA-F_]{16,40}(?:-O[0-9A-Z]{1,63})?", str(r.get("client_id") or ""))
        r["vr_isolated"] = bool(m and m.group(0) in isolated)
    return jsonify({"case_id": case_id, "rows": rows, "total": len(rows),
                    "is_stale": bool(store.stale_member_runs(case_id, d))})


def _cf_reply(res):
    if res.get("error") == "case not found":
        return jsonify(res), 404
    return jsonify(res), (400 if res.get("error") else 200)


@case_bp.route("/api/cases/<case_id>/files", methods=["POST"])
def upload_case_file(case_id):
    """multipart: file, name, description (both required), host, time, source,
    finding_id (a Timeline row: host / time / title are then taken from the case),
    data_type (log data: siem / firewall / edr / idp / proxy / other -- parsed and
    used in the analysis). Up to 100 MB; SHA-256 recorded.

    Larger files come in chunks first (tus, purpose "case_file") and are then
    added here by `upload_id` + `file_name` instead of `file`: same fields, same
    checks, same answer, no size cap."""
    fm = request.form
    upload_id = (fm.get("upload_id") or "").strip()
    if upload_id:
        src = _case_files.finished_upload(upload_id)
        if not src:
            # An upload sent for another use (a hunt zip first tried as a Velociraptor
            # collection) is not "incomplete": say what it is.
            from services.upload_purpose import upload_purpose
            other = upload_purpose(upload_id, _case_files.UPLOADS_DIR)
            if other and other != "case_file":
                return jsonify({"error": f"that upload was sent for another use ({other}), not as external "
                                         "data -- send the file again from here"}), 400
            return jsonify({"error": "that upload is not complete on the server -- send the file again"}), 400
        stream, file_name = None, fm.get("file_name", "")
    else:
        f = request.files.get("file")
        if not f or not f.filename:
            return jsonify({"error": "no file"}), 400
        src, stream, file_name = None, f.stream, f.filename
        # The organisation's answered questionnaire, uploaded here instead of in the chat:
        # imported the same way (Timeline, Risk, people's cards, the page kept as a file).
        if file_name.lower().endswith((".html", ".htm")):
            import io
            data = stream.read(5 * 1024 * 1024 + 1)
            if len(data) <= 5 * 1024 * 1024 and b'id="intact-answers"' in data:
                try:
                    res = store.it_questions_import(case_id, data.decode("utf-8", "replace"), apply=True)
                except ValueError as e:
                    return jsonify({"error": str(e)}), 400
                return _cf_reply(res.get("kept_file") or {"error": "answers imported; the page was not kept"})
            stream = io.BytesIO(data + (stream.read() or b""))
    try:
        return _cf_reply(_case_files.add(case_id, stream, file_name, name=fm.get("name", ""),
                                         description=fm.get("description", ""), host=fm.get("host", ""),
                                         time=fm.get("time", ""), source=fm.get("source", ""),
                                         finding_id=fm.get("finding_id", ""),
                                         source_other=fm.get("source_other", ""),
                                         data_type=fm.get("data_type", ""), src_path=src))
    finally:
        if src:                    # moved in on success; a refused one is not kept
            import os
            for p in (src, src + ".info"):
                try:
                    os.remove(p)
                except OSError:
                    pass


@case_bp.route("/api/cases/<case_id>/files/identify", methods=["POST"])
def identify_case_files(case_id):
    """What each file is, before it is uploaded. multipart: `files` = JSON
    [{name, size}], and for number i the parts `head<i>` (its first 64 KB, or 1 MB of a
    large .gz) and, for a zip or a .gz, `tail<i>` (its last bytes, 256 KB at most). Answers in the same order; nothing is kept.
    `needs` is the disk space each one takes, `disk` what the disk has."""
    import json
    from services.fusion import file_types, storage_check
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    try:
        files = [(str(f["name"]), int(f["size"])) for f in json.loads(request.form.get("files") or "[]")][:50]
    except (ValueError, TypeError, KeyError):
        return jsonify({"error": "files must be a JSON list of {name, size}"}), 400

    def part(key, cap):
        f = request.files.get(key)
        return f.stream.read(cap) if f else b""
    out = []
    for i, (name, size) in enumerate(files):
        head, tail = part(f"head{i}", storage_check.HEAD), part(f"tail{i}", storage_check.TAIL)
        try:
            out.append({**file_types.identify(name, size, head, tail), "needs": storage_check.needs(name, size, head, tail)})
        except Exception as e:                             # noqa: BLE001 -- one odd file, not the folder
            out.append({"kind": "skip", "type": "unknown", "why": f"its type could not be read: {e}", "needs": size})
    return jsonify({"files": out, "disk": storage_check.disk()})


@case_bp.route("/api/cases/<case_id>/files/<file_id>", methods=["GET"])
def download_case_file(case_id, file_id):
    item = next((x for x in _case_files.listing(store.get_case(case_id) or {}) if x["id"] == file_id), None)
    p = _case_files.path_of(case_id, file_id)
    if not item or not p:
        return jsonify({"error": "no such file"}), 404
    # ?inline=1 shows a PICTURE in the page (the report's evidence section). Only
    # raster pictures, by our own type table — never an uploaded .html or .svg,
    # which the browser would run on the appliance's origin.
    mime = _case_files.picture_mime(item["file_name"])
    inline_picture = bool(request.args.get("inline") and item["kind"] == "image" and mime)
    from services import users
    if not inline_picture and not users.caller_has(session, users.OPERATOR):
        # Read-only gets the report's own pictures in the page, never the raw
        # evidence (the policy entry is READONLY only for that).
        return jsonify({"error": "forbidden", "message": "Your role does not allow this."}), 403
    if inline_picture:
        resp = send_file(p, mimetype=mime, as_attachment=False)
    else:
        resp = send_file(p, as_attachment=True, download_name=item["file_name"])
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def _model_window():
    """The selected model's context window, for the External data tab (what an
    unrecognised attachment can be given to the model whole). None while the AI
    switch is off or has no key: the page then showed a model's tokens and cost for
    a file no model would ever read."""
    if not _llm_enabled():
        return None
    try:
        from services.fusion import external_logs
        return external_logs.model_window()
    except Exception:                                      # noqa: BLE001 -- a hint, never an error
        return None


@case_bp.route("/api/cases/<case_id>/files/<file_id>/facts", methods=["GET"])
def case_file_facts(case_id, file_id):
    """The facts condensed from an incident-notes attachment (the Data tab)."""
    from services.fusion import external_logs
    item = next((x for x in _case_files.listing(store.get_case(case_id) or {}) if x["id"] == file_id), None)
    if not item or item.get("data_type") != external_logs.NOTES or not item.get("run_id"):
        return jsonify({"error": "no incident notes with that id"}), 404
    data = store._agentic_collected_data(item["run_id"], {}) or {}
    return jsonify({"facts": data.get(external_logs.FACTS_KEY) or []})


@case_bp.route("/api/cases/<case_id>/files/<file_id>/inside", methods=["GET"])
def case_file_inside(case_id, file_id):
    """The files in an added archive, each with its state (the External data tab)."""
    item = next((x for x in _case_files.listing(store.get_case(case_id) or {}) if x["id"] == file_id), None)
    if not item:
        return jsonify({"error": "no such file"}), 404
    return jsonify(_case_files.inside(item))


@case_bp.route("/api/cases/<case_id>/files/<file_id>", methods=["PATCH"])
def update_case_file(case_id, file_id):
    """{name?, description?, host?, time?, source?, source_other?, ai?, finding_id: "" to unlink,
    version?: the item's version the edit form loaded}"""
    b = request.get_json(silent=True) or {}
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    stamp, refused = _claim_edit(case_id, "file:" + str(file_id), b)
    if refused:
        return refused
    res = _case_files.update(case_id, file_id, b)
    if res.get("error"):
        store.release_edit(case_id, "file:" + str(file_id), stamp)
    else:
        res["version"] = stamp["v"]
    return _cf_reply(res)


@case_bp.route("/api/cases/<case_id>/files/<file_id>", methods=["DELETE"])
def delete_case_file(case_id, file_id):
    return _cf_reply(_case_files.delete(case_id, file_id))


@case_bp.route("/api/cases/<case_id>/hosts/status", methods=["POST"])
def set_host_status(case_id):
    """{asset_id, status}: the analyst's host status; "" clears it. A label only."""
    b = request.get_json(silent=True) or {}
    res = store.set_host_status(case_id, b.get("asset_id"), b.get("status"))
    if res.get("error") == "case not found":
        return jsonify(res), 404
    return jsonify(res), (400 if res.get("error") else 200)


@case_bp.route("/api/cases/<case_id>/zoom_targets", methods=["GET"])
def get_zoom_targets(case_id):
    """Macro->micro zoom presets: the suspicious (host-cluster, time-window) hotspots
    an operator can one-click narrow to. Only meaningful for a MACRO-altitude case
    (returns [] for a focused one). Deterministic — no LLM, no re-fuse."""
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    altitude, reason, targets, g = store.scope_cards(case_id, d)
    if targets:
        # The decision model's estimate for each window, when on and current
        # (computed after the fuse, never here — this route must stay instant and
        # deterministic).
        try:
            from services.fusion import decision_model as dm
            dm.attach_scope_estimates(targets, d, g)
        except Exception:                                 # noqa: BLE001
            pass
        # The model named each window in the report ("### Timeframe 3 — Ransomware
        # prep & C2"); carry that onto the card so it says what the window IS, not
        # only when it was. Absent (deterministic report, or not yet narrated) the
        # card keeps its date/count title.
        render.name_cards_from_report(targets, d.get("report_md") or "")
    out = {"case_id": case_id, "altitude": altitude, "reason": reason, "targets": targets}
    # Story engine: why the case is macro (the report's own opening, word for word) and
    # the leads, which link to no story and had no card at all (2026-12-17).
    try:
        if render.stories_engine():
            from services.fusion import case_mode as _cm, story_report as _sr
            sp = store.case_stories(case_id, d)
            out["leads"] = [{k: s.get(k) for k in ("start", "hosts", "host_count", "title", "severity",
                                                     "belief_word", "zoom")}
                            for s in sp.get("leads") or [] if s.get("zoom")]
            out["leads_total"] = int(sp.get("leads_total") or 0)
            # Every rule set aside as routine, worst first, with why: nothing put away is out
            # of sight on the tab either (2026-12-17).
            rr = sp.get("routine_rules") or []
            out["routine"] = [{k: r.get(k) for k in ("rule", "hosts", "rows", "severity", "why", "first", "last")}
                              for r in rr[:60]]
            out["routine_total"] = {"rules": len(rr), "rows": sum(int(r.get("rows") or 0) for r in rr)}
            if sp.get("stories"):
                out["explain"] = _sr.why_macro(sp, _cm.of(d))
    except Exception as e:                                # noqa: BLE001
        print(f"[FUSION] zoom_targets leads skipped on {case_id}: {e}", flush=True)
    return jsonify(out)


@case_bp.route("/api/cases/<case_id>/stories", methods=["GET"])
def get_stories(case_id):
    """The attacker stories: the most believable chains of steps, each with why its steps
    belong together, its weakest link and the questions that would change it (story.py).
    Deterministic, no LLM; recalculated from the case's current verdicts."""
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    res = store.case_stories(case_id, d)
    # The narrative the last report wrote for each story still standing (cached by story
    # id, no model call here): the page shows the story and its telling in one place.
    try:
        from services.fusion import story_report as _sr
        told = _sr.narratives_for(d, res, mode=res.get("mode"), language=d.get("language", "en"),
                                  audience=d.get("audience", "both"))
    except Exception:                                    # noqa: BLE001 -- the stories still show
        told = {}
    res = {**res, "stories": [{**s, "narrative": told.get(s["id"], "")} for s in res.get("stories", [])]}
    return jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/zoom", methods=["POST"])
def apply_zoom(case_id):
    """Turn a time window into a SCOPE (the Analysis tab's phase cards called this until
    the stories replaced them, 2026-12-02): save its time window and select it, so every
    tab shows the part of the case inside that window. Deterministic and instant —
    nothing is fused, nothing is copied, and the case's own settings are untouched.
    The report for the scope is the operator's next click.
    Body: {window:{start,end}, host_labels:[...], label?, name?}."""
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    body = request.get_json(silent=True) or {}
    win = body.get("window") or {}
    keep = {h for h in (body.get("host_labels") or []) if h}
    if not (win.get("start") and win.get("end")):
        return jsonify({"error": "a scope needs window.start and window.end"}), 400
    # A phase card is a SCOPE: it saves the window and selects it. It used to
    # re-fuse the case into that window and rewrite excluded_hosts to "everything
    # but these", which destroyed the case's own view and could not be undone.
    sid = store.create_scope(case_id, body.get("label"),
                             {"start": win["start"], "end": win["end"]},
                             name=body.get("name"))
    # An EPISODE card is its hosts too: the page sends the case's other hosts, hidden
    # in this scope only (Configuration -> Hosts shows and undoes it). Never all of
    # them: a scope that hides every host shows nothing.
    from services.fusion import keys as _keys
    hide = [h for h in (body.get("hidden_hosts") or []) if isinstance(h, str) and h.strip()]
    # Compared as the scope filter compares (DNS suffix and trailing $ dropped): an
    # episode on web01.prod must not be hidden by "web01.dev".
    if hide and keep and not ({_keys.norm_host(h) for h in keep} & {_keys.norm_host(h) for h in hide}):
        store.set_scope_hidden_hosts(case_id, hide)
    return jsonify({"case_id": case_id, "status": "scoped", "scope": sid,
                    "hosts_in_window": sorted(keep), "window": win})


@case_bp.route("/api/cases/<case_id>/scopes", methods=["POST"])
def create_case_scope(case_id):
    """Create a scope — a saved time window this case can be read through — and
    select it. Nothing is fused and no evidence is copied. Body: {window:{start,end},
    label?}."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    body = request.get_json(silent=True) or {}
    try:
        sid = store.create_scope(case_id, body.get("label"), body.get("window") or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"case_id": case_id, "scope": sid, "status": "created"})


@case_bp.route("/api/cases/<case_id>/scope", methods=["POST"])
def switch_case_scope(case_id):
    """Select one of this case's saved scopes. A VIEW CHANGE: no fuse, no model
    call, no evidence touched. Body: {id}."""
    body = request.get_json(silent=True) or {}
    sid = (body.get("id") or "").strip()
    if not sid:
        return jsonify({"error": "scope id required"}), 400
    try:
        return jsonify({"case_id": case_id, **store.switch_scope(case_id, sid)})
    except KeyError as e:
        return jsonify({"error": str(e)}), 404
    except store.ReportGenerationBusy:
        return jsonify({"error": "a report is being generated for this case — wait "
                                 "for it to finish", "busy": True}), 409
    # FusionBusy is left to the blueprint's own handler, so every route answers it
    # the same way (tests/test_case_fuse_races.py).


@case_bp.route("/api/cases/<case_id>/scope/hosts", methods=["PUT"])
def set_scope_hosts(case_id):
    """Hide hosts in the selected scope only. Body: {hidden:[host, ...]}. No fuse;
    other scopes and Configuration's case-wide exclusion are untouched."""
    body = request.get_json(silent=True) or {}
    if not isinstance(body.get("hidden"), list):
        return jsonify({"error": "hidden must be a list of hosts"}), 400
    try:
        return jsonify({"case_id": case_id, **store.set_scope_hidden_hosts(case_id, body["hidden"])})
    except KeyError as e:
        return jsonify({"error": str(e)}), 404


@case_bp.route("/api/cases/<case_id>/scopes/<scope_id>", methods=["DELETE"])
def delete_case_scope(case_id, scope_id):
    """Forget a saved window and the report and chat written in it. No evidence is
    deleted — the case's graph, verdicts and identities are untouched."""
    try:
        return jsonify({"case_id": case_id, **store.delete_scope(case_id, scope_id)})
    except KeyError as e:
        return jsonify({"error": str(e)}), 404
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@case_bp.route("/api/cases/<case_id>/investigate", methods=["POST"])
def investigate_case(case_id):
    """Agentic drill-down: the model investigates a QUESTION by calling retrieval
    tools (list_findings / search / evidence / clusters) over the graph + raw
    evidence, grounding every claim in what they return. On-demand — costs several
    LLM calls — so it's an explicit 'dig deeper', not the default report path."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    q = (request.get_json(silent=True) or {}).get("question")
    if not q:
        return jsonify({"error": "question required"}), 400
    from services.fusion import investigate as _inv
    rid = store._ws().create_automation_run("investigation", f"investigate {case_id}")
    # investigate() already turns transport failures (A3) and tool crashes (A2) into
    # a graceful result; this guard is defense-in-depth so any UNEXPECTED raise still
    # returns clean JSON instead of an opaque 500.
    try:
        res = _inv.investigate(case_id, q, run_id=rid)
    except Exception as e:  # noqa: BLE001
        return jsonify({"case_id": case_id, "question": q, "steps": [],
                        "error": f"investigation failed: {type(e).__name__}: {e}"}), 500
    # persist into the case's chat history (same cap/atomicity as a chat turn), so
    # the grounded answer survives reloads and feeds later chat turns as context
    try:
        trace = " → ".join(s.get("tool", "?") for s in (res.get("steps") or []))
        content = (res.get("answer") or "") + (
            f"\n\n---\n_🔧 investigated via: {trace}"
            + (" · step budget reached" if res.get("truncated") else "") + "_"
            if trace else "")
        store.append_chat_exchange(case_id, q, content, user=_caller_name())
    except Exception:
        pass                                  # persistence is a convenience, never a 500
    return jsonify({"case_id": case_id, "question": q, **res})


def _deep_run(case_id, rid, q, me, thread):
    """The lead agent's run (services/fusion/agents.py), off the request: its answer and
    the cards it proposed land in the asker's chat thread like any chat turn."""
    from services.fusion import agents
    try:
        res = agents.deep_investigate(case_id, q, user=me, thread=thread, run_id=rid)
    except Exception as e:                                  # noqa: BLE001 -- said in the chat, not lost
        res = {"error": f"{type(e).__name__}: {e}"[:300]}
    if res.get("error"):
        # a terminal status whatever failed, or the page polls for ever (review 2026-12-20)
        agents._progress(case_id, rid, lambda rec: rec.update(status="failed", error=str(res["error"])[:300]))
    answer = res.get("answer") or ("⚠️ The investigation did not finish: " + str(res.get("error") or "no answer"))
    try:
        store.append_chat_exchange(case_id, q, answer, user=me, thread=thread,
                                   actions=[a["id"] for a in (res.get("proposals") or []) if a.get("id")])
    except Exception:                                       # noqa: BLE001
        pass


@case_bp.route("/api/cases/<case_id>/deep", methods=["POST"])
def deep_investigation(case_id):
    """{question, thread?}: the lead agent plans, sends helper agents to dig (case data
    and raw data narrowly: a host, a window, a value), merges, and proposes changes as
    cards. 202 + {run_id}; GET .../deep/<run_id> is its live progress."""
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    q = (b.get("question") or "").strip()
    if not q:
        return jsonify({"error": "question required"}), 400
    me, may_ask, may_take_over = _chat_rights(det)
    thread = str(b.get("thread") or me)
    if thread == store.EARLIER_CHAT or not may_ask or (thread != me and not may_take_over):
        return jsonify({"error": "ask in your own chat"}), 403
    from services.fusion import agents
    rid = agents.new_run_id() if hasattr(agents, "new_run_id") else "deep:" + __import__("uuid").uuid4().hex[:12]
    import threading as _th
    _th.Thread(target=_deep_run, args=(case_id, rid, q, me, thread), daemon=True,
               name=f"deep-{case_id}").start()
    return jsonify({"case_id": case_id, "run_id": rid, "status": "started"}), 202


@case_bp.route("/api/cases/<case_id>/deep/<run_id>", methods=["GET"])
def deep_investigation_progress(case_id, run_id):
    """The lead agent's live progress: its helpers, each one's goal, status and steps."""
    from services.fusion import agents
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    p = agents.get_progress(det, run_id)
    return (jsonify({"case_id": case_id, "run_id": run_id, **p}) if p
            else (jsonify({"case_id": case_id, "run_id": run_id, "status": "starting"}), 200))


@case_bp.route("/api/cases/<case_id>/chat/files", methods=["POST"])
def chat_drop_files(case_id):
    """multipart: files (repeated), note (optional: the message that came with them).
    Each file goes where it belongs -- a collection imported, a log export parsed as
    external data, notes kept as the customer's account, anything else a case file
    (services/fusion/chat_files.py, every case_files.add check applies)."""
    from services.fusion import chat_files as _chat_files
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    files = [f for f in request.files.getlist("files") if f and f.filename]
    # A file over 100 MB comes the External data way -- in chunks first (tus, purpose
    # "case_file") -- then here by upload_id, and is read like any other chat file: notes,
    # a log or a tool's export, a collection, or evidence (2026-12-21).
    upload_id = (request.form.get("upload_id") or "").strip()
    big = None
    if upload_id:
        from services.fusion import case_files as _cf
        big = _cf.finished_upload(upload_id)
        if not big:
            return jsonify({"error": "that upload is not complete on the server -- send the file again"}), 400
        files.append((request.form.get("file_name") or "file", open(big, "rb"), big))
    if not files:
        return jsonify({"error": "no files"}), 400
    me, may_ask, may_take_over = _chat_rights(store.get_case(case_id) or {})
    thread = str(request.form.get("thread") or me)
    # the chat route's own rule: your thread, or a colleague's for the owner / an Admin
    if thread == store.EARLIER_CHAT or not may_ask or (thread != me and not may_take_over):
        return jsonify({"error": "add files in your own chat"}), 403
    note = request.form.get("note", "")
    try:
        res = _chat_files.intake(case_id, files, user=me, note=note)
    finally:
        if big:
            import os
            files[-1][1].close()
            for p in (big, big + ".info"):        # moved in on success; a refused one is not kept
                try:
                    os.remove(p)
                except OSError:
                    pass
    from services.fusion import case_files, image_review
    pictures = [x for x in res["files"] if x.get("file_id") and x.get("kind") == "file"
                and case_files.picture_mime(x.get("name"))]
    provider = request.form.get("vision", "")
    if provider and pictures:
        image_review.describe(case_id, pictures, note, provider, res)
    # Kept in the asker's chat like a turn: the drop and what was done with each file.
    try:
        names = ", ".join(getattr(f, "filename", None) or f[0] for f in files[:10]) + (f" +{len(files) - 10}" if len(files) > 10 else "")
        store.append_chat_exchange(case_id, f"📎 {names}" + (f"\n\n{note}" if note else ""),
                                   res.get("summary") or "", user=me, thread=thread,
                                   links=[{"label": "View picture", "href": f"/api/cases/{case_id}/files/{x['file_id']}?inline=1"}
                                          for x in pictures])
    except Exception:                                       # noqa: BLE001 -- the files are in either way
        pass
    return jsonify(res)


@case_bp.route("/api/cases/<case_id>/containment", methods=["GET"])
def containment_plan(case_id):
    """What to contain, in what order and why, per host, account and indicator
    (services/fusion/containment.py; deterministic, no model)."""
    from services.fusion import containment
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, **containment.plan(case_id, det)})


@case_bp.route("/api/cases/<case_id>/missing_data", methods=["GET"])
def missing_data(case_id):
    """What evidence is missing: what the system can collect itself, and what to ask the
    organisation for, with exact windows and indicators (services/fusion/data_gaps.py)."""
    from services.fusion import data_gaps
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    lang = "he" if request.args.get("lang") == "he" else "en"
    return jsonify({"case_id": case_id, **data_gaps.gaps(case_id, det, language=lang)})


@case_bp.route("/api/cases/<case_id>/intake", methods=["GET"])
def intake_interview(case_id):
    """The opening interview for the case (services/fusion/intake.py): what happened /
    why hunt now, by case type, in English or Hebrew (?lang=he|en)."""
    from services.fusion import intake
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, **intake.interview(det, request.args.get("lang")),
                    "pending": intake.is_pending(det), "state": det.get("intake")})


@case_bp.route("/api/cases/<case_id>/intake", methods=["POST"])
def intake_answer(case_id):
    """{answers: {id: text} | "free text"} or {skip: true}. The answers become the case's
    reported context (incident notes), read by the chat, the report and the lead agent."""
    from services.fusion import intake
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = intake.skip(case_id, _caller_name()) if b.get("skip") else \
        intake.save_answers(case_id, b.get("answers"), _caller_name())
    flask_g.case_logged = True
    return jsonify({"case_id": case_id, **(res or {})}), (400 if (res or {}).get("error") else 200)


@case_bp.route("/api/cases/<case_id>/org_questions", methods=["GET"])
def org_questions(case_id):
    """Legacy candidate rows for API readers. AI exports use timeline_questions_export.
    ?lang=he and ?refine=1 reword them through the case's masked model."""
    from services.fusion import intake, it_questions as itq
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    g = store.view_graph(case_id, det)
    qs = itq.org_questions(case_id, det, g, stories=store.case_stories(case_id, det))
    if request.args.get("summary") in ("1", "true"):
        # The toolbar's "Ask the organisation (N)": what is open, no wording, no model.
        try:
            from services.fusion import data_gaps
            req = len(data_gaps.gaps(case_id, det, g).get("external") or [])
        except Exception:                                   # noqa: BLE001 -- the questions still count
            req = 0
        # Legacy candidate count. This is independent of generated questions.
        # KESTREL read "Ask the organisation (1612)" for a page of 48
        nq = len(qs)
        return jsonify({"case_id": case_id, "questions": nq, "requests": req, "open": nq + req,
                        "open_rows": getattr(itq.org_questions, "total", nq)})
    lang = intake.language(det, request.args.get("lang"))
    if request.args.get("refine") in ("1", "true"):
        qs = itq.refine_with_model(qs, lang, store._masked_model_call(case_id, det, g))
    return jsonify({"case_id": case_id, "language": lang, "questions": qs,
                    "total": getattr(itq.org_questions, "total", len(qs))})


@case_bp.route("/api/cases/<case_id>/autopilot", methods=["GET"])
def autopilot_status(case_id):
    """Autopilot (services/fusion/autopilot.py): on/off, its runs, and what waits for a person."""
    from services.fusion import autopilot
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "enabled": autopilot.enabled(det), "decisions": autopilot.decisions(det),
                    "running": autopilot.running(case_id), "closed": det.get("case_status") == "closed",
                    "runs": det.get("autopilot_runs") or [], **autopilot.waiting(det)})


@case_bp.route("/api/cases/<case_id>/autopilot", methods=["POST"])
def autopilot_control(case_id):
    """{enabled: bool} switches it; {run: true} starts a run now (202)."""
    from services.fusion import autopilot
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    if b.get("run") and str(det.get("case_status") or "").lower() == "closed":
        return jsonify({"error": "Reopen this case before investigating."}), 409
    if "enabled" in b:
        if not isinstance(b["enabled"], bool):
            return jsonify({"error": "enabled must be true or false"}), 400
        autopilot.set_enabled(case_id, b["enabled"], user=_caller_name())
    if "decisions" in b:
        if b["decisions"] not in (autopilot.REVIEW, autopilot.AUTO):
            return jsonify({"error": "decisions must be review or auto"}), 400
        autopilot.set_decisions(case_id, b["decisions"], user=_caller_name())
    if b.get("run"):
        if not autopilot.enabled(store.get_case(case_id) or {}):
            return jsonify({"error": "autopilot is off for this case"}), 409
        autopilot.start(case_id, force=True)   # the analyst asked: the lead agent runs now
        return jsonify({"case_id": case_id, "status": "started"}), 202
    det = store.get_case(case_id) or {}
    return jsonify({"case_id": case_id, "enabled": autopilot.enabled(det), "decisions": autopilot.decisions(det)})


@case_bp.route("/api/cases/inbox", methods=["GET"])
def cases_inbox():
    """What waits for a person across the cases the caller may see: cards, questions,
    autopilot pauses -- longest waiting first."""
    from services import case_access, workflow_service as ws
    from services.fusion import autopilot
    hidden = case_access.hidden_case_ids(case_access.caller_row(session))
    # SQLite only, no orphan sweep (that one writes) and no Elasticsearch: cases live here
    rows = [r for r in (ws.load_workflows() or [])
            if r.get("automation_type") == "case" and (r.get("run_id") or r.get("id")) not in hidden]
    return jsonify({"cases": autopilot.inbox(rows)})


@case_bp.route("/api/cases/<case_id>/findings/<finding_id>/evidence", methods=["GET"])
def finding_evidence(case_id, finding_id):
    """Drill from a finding to the RAW rows its evidence locators point at — the
    retrieval primitive behind on-demand deepening (and the future agentic loop)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    rows = store.get_evidence_rows(case_id, finding_id)
    return jsonify({"case_id": case_id, "finding_id": finding_id,
                    "count": len(rows), "rows": rows})


@case_bp.route("/api/cases/<case_id>", methods=["PATCH"])
def update_case(case_id):
    """Case details: name, case_status, case_owner, case_description, velo_org.
    Labels only — no re-fuse."""
    b = request.get_json(silent=True) or {}
    bad_org = _velo_org_error(b, case_id)
    if bad_org:
        return jsonify({"error": bad_org}), 400
    old_name = (store.get_case(case_id) or {}).get("name")
    if not old_name and not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    stamp, refused = _claim_edit(case_id, "details", b)
    if refused:
        return refused
    res = store.update_case_info(case_id, b)
    if res.get("error"):
        store.release_edit(case_id, "details", stamp)
    else:
        res["version"] = stamp["v"]
    if res.get("error") == "case not found":
        return jsonify(res), 404
    new_name = (store.get_case(case_id) or {}).get("name")
    if not res.get("error") and old_name and new_name and new_name != old_name:
        # The case's Timesketch sketch carries its name; follow the rename. In the
        # background: Timesketch may be slow or down, and the save is done.
        import threading
        from config import TIMESKETCH_CONFIG
        from services.timesketch_service import rename_sketch
        from services import case_access

        def _rename():
            rename_sketch(old_name, new_name, TIMESKETCH_CONFIG)
            case_access.touched(case_id)     # a restricted sketch is found by its new name now
        threading.Thread(target=_rename, daemon=True).start()
    elif not res.get("error") and "velo_org" in b:
        from services import case_access
        case_access.touched(case_id)         # a restricted case's new org is restricted
    return jsonify(res), (400 if res.get("error") else 200)


@case_bp.route("/api/cases/<case_id>", methods=["DELETE"])
def delete_case(case_id):
    """Delete a workspace and everything in it (its tagged runs + baseline). The
    built-in Default and System workspaces cannot be deleted (409)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    res = store.delete_case(case_id)
    if not res.get("deleted"):
        code = 409 if "cannot be deleted" in (res.get("error") or "") else 400
        return jsonify(res), code
    from services import case_access
    case_access.touched(case_id)             # a restricted case's org opens up again
    return jsonify({"case_id": case_id, **res})


# ---- portable case bundles (move a case between appliances) --------------------
# Export builds a multi-GB archive, so it CANNOT happen inside the request: nginx
# gives up waiting for a first byte after 300s and buffers the response besides.
# The route starts a background run and hands back its id; the finished file is
# fetched separately. Import is the mirror image, fed by the resumable tus upload
# path (the /api/ route caps at 500 MB, which one member payload already exceeds).


def _bundle_thread(target, run_id, *args, **kwargs):
    """Run a bundle job on a daemon thread, owning the run's terminal state and
    releasing `lock` no matter how it ends.

    The run is registered for cancellation before the thread starts, so the Stop
    button in Settings → Actions reaches it — a Stop that renders but does nothing
    is worse than no Stop at all.
    """
    import threading
    import traceback
    from services import workflow_service as ws
    lock = kwargs.pop("lock", None)
    cancel = ws.register_cancel_event(run_id)

    def _worker():
        try:
            res = target(*args, run_id=run_id, cancel=cancel, **kwargs)
            # No force=: if anything logged at error level, the platform's safety
            # net demotes this to 'failed', which is exactly right — a bundle with
            # an error in its log is not one to hand an operator as finished.
            ws.update_run_status(run_id, "completed", progress=100, details=res)
        except Exception as e:                            # noqa: BLE001
            if cancel.is_set():
                return          # request_stop() already marked it cancelled
            traceback.print_exc()
            ws.add_log_to_run(run_id, f"{e}", "error")
            ws.update_run_status(run_id, "failed", error=str(e))
        finally:
            try:
                ws.unregister_cancel(run_id)
            except Exception:
                pass
            if lock is not None:
                try:
                    lock.release()
                except Exception:
                    pass

    threading.Thread(target=_worker, daemon=True).start()


@case_bp.route("/api/cases/<case_id>/export", methods=["POST"])
def export_case(case_id):
    """Start building a portable bundle for this case. 202 + {run_id}."""
    from services import workflow_service as ws
    from services.fusion import case_bundle

    try:
        plan = case_bundle.plan_export(case_id)          # validates before we commit
    except case_bundle.BundleError as e:
        msg = str(e)
        return jsonify({"error": msg}), (404 if "not found" in msg else 409)

    if not _export_lock.acquire(blocking=False):
        return jsonify({"error": "an export is already in progress; try again shortly",
                        "busy": True}), 409
    try:
        run_id = ws.create_automation_run(
            "case_export", f"Export case: {plan['name']}",
            # started_in: the Workflows page of the case the operator exported
            # from lists it too (storage.list_workflow_summaries).
            details={"case_id": case_id, "case_name": plan["name"],
                     "started_in": getattr(flask_g, "case_id", None),
                     "runs_exported": len(plan["member_ids"]),
                     "estimate_bytes": plan["estimate_bytes"]})
    except Exception as e:                                # noqa: BLE001
        _export_lock.release()
        return jsonify({"error": str(e)}), 500

    _bundle_thread(case_bundle.export_case_bundle, run_id, case_id, lock=_export_lock)
    return jsonify({"run_id": run_id, "case_id": case_id,
                    "estimate_bytes": plan["estimate_bytes"]}), 202


def _report_engine_behind(d) -> bool:
    try:
        from services.fusion import correlate
        return bool((d.get("report_md") or "").strip()) and d.get("report_engine") != correlate.FUSION_ENGINE
    except Exception:                                     # noqa: BLE001
        return False


@case_bp.route("/api/cases/<case_id>/relevance", methods=["POST"])
def start_relevance(case_id):
    """Score the case's raw collected rows with the decision model — a System action.
    202 + {run_id}."""
    from services import workflow_service as ws
    from services.fusion import decision_model as dm
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    if not dm.enabled("relevance"):
        return jsonify({"error": "Relevance scoring is off — enable the decision model "
                                 "in Settings → Agentic, with the OpenRouter provider"}), 409
    if not _relevance_lock.acquire(blocking=False):
        return jsonify({"error": "a relevance run is already in progress; try again shortly",
                        "busy": True}), 409
    try:
        run_id = ws.create_automation_run(
            "decision_relevance", f"Score collected rows (decision model): {d.get('name') or case_id}",
            details={"case_id": case_id, "case_name": d.get("name"),
                     "started_in": getattr(flask_g, "case_id", None)})
    except Exception as e:                                # noqa: BLE001
        _relevance_lock.release()
        return jsonify({"error": str(e)}), 500
    _bundle_thread(dm.score_relevance, run_id, case_id, lock=_relevance_lock)
    return jsonify({"run_id": run_id, "case_id": case_id}), 202


@case_bp.route("/api/cases/<case_id>/relevance", methods=["GET"])
def get_relevance(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    return jsonify(d.get("decision_relevance") or {})


@case_bp.route("/api/cases/export/<run_id>/download", methods=["GET"])
def download_case_bundle(run_id):
    """Stream the archive built by `run_id`. Streamed by send_file, so the first
    byte leaves immediately however big the file is."""
    import os
    from flask import send_file
    from services import workflow_service as ws
    from services.fusion import case_bundle

    from services import case_access
    run = ws.get_automation_run(run_id)
    if not run or run.get("automation_type") != "case_export" \
            or not case_access.run_visible(run, case_access.caller_row(session)):
        return jsonify({"error": "no such export"}), 404
    det = run.get("details") or {}
    path = det.get("bundle_path")
    if not path:
        return jsonify({"error": "the export has not finished yet"}), 404
    # Containment: the path came out of a run row, and a run row is not a
    # trustworthy source of filesystem paths.
    real = os.path.realpath(path)
    if not real.startswith(os.path.realpath(case_bundle.EXPORT_DIR) + os.sep):
        return jsonify({"error": "that file is not an export bundle"}), 400
    if not os.path.exists(real):
        return jsonify({"error": "This bundle is no longer on disk (a Maintenance "
                                 "purge removes old exports). Export the case again."}), 410
    return send_file(real, as_attachment=True,
                     download_name=det.get("bundle_name") or f"{run_id}{case_bundle.BUNDLE_EXT}",
                     mimetype="application/zip")


@case_bp.route("/api/cases/import", methods=["POST"])
def import_case():
    """Import a bundle sent directly as multipart `file`.

    Kept for the API and the tests. The UI uses the tus path instead: nginx caps
    /api/ bodies at 500 MB and one member payload is bigger than that on its own.
    """
    import os
    from services import workflow_service as ws
    from services.fusion import case_bundle

    f = request.files.get("file")
    if f is None:
        return jsonify({"error": "no bundle provided — send the .intactcase.zip as "
                                 "multipart 'file'"}), 400
    if not _import_lock.acquire(blocking=False):
        return jsonify({"error": "an import is already in progress; try again shortly",
                        "busy": True}), 409
    tmp_dir = os.path.join(case_bundle.EXPORT_DIR, "incoming")
    tmp = os.path.join(tmp_dir, f"upload-{os.getpid()}-{id(f)}.zip")
    run_id = None
    try:
        os.makedirs(tmp_dir, exist_ok=True)
        f.save(tmp)
        run_id = ws.create_automation_run(
            "case_import", f"Import case: {f.filename or 'bundle'}",
            details={"filename": f.filename or "bundle",
                     "started_in": getattr(flask_g, "case_id", None)})
        from services import case_access
        res = case_bundle.import_case_bundle(tmp, run_id=run_id,
                                             name=request.form.get("name") or None,
                                             importer=(case_access.caller_row(session) or {}).get("username") or None)
        ws.update_run_status(run_id, "completed", progress=100, details=res)
        return jsonify(res)
    except Exception as e:                                # noqa: BLE001
        if run_id:
            ws.add_log_to_run(run_id, f"{e}", "error")
            ws.update_run_status(run_id, "failed", error=str(e))
        return jsonify({"error": str(e)}), 400
    finally:
        try:
            os.remove(tmp)
        except Exception:
            pass
        _import_lock.release()


@case_bp.route("/api/cases/<case_id>/attach", methods=["POST"])
def attach(case_id):
    # Every sibling <case_id>-scoped route checks this; attach() didn't —
    # store.attach_runs() doesn't raise on a bogus id, so a typo'd/stale
    # case_id would silently tag runs to a phantom case (they'd vanish from
    # every real case with no error), an evidence-contamination risk.
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    d = request.get_json(silent=True) or {}
    rids = d.get("run_ids") or ([d["run_id"]] if d.get("run_id") else [])
    if not rids:
        return jsonify({"error": "run_ids required"}), 400
    members, rejected = store.attach_runs(case_id, rids)
    resp = {"case_id": case_id, "member_run_ids": members}
    if rejected:
        from services import case_access
        hidden = case_access.hidden_case_ids(case_access.caller_row(session))
        # A restricted case's id is need-to-know: the run is named, its owner not.
        resp["rejected"] = [dict(r, owner_case_id=None) if r.get("owner_case_id") in hidden else r
                            for r in rejected]
        resp["warning"] = (
            f"{len(rejected)} run(s) already belong to a different case and were "
            f"NOT attached (a run may only belong to one case at a time)."
        )
    if d.get("watch"):                                  # auto-fuse when in-flight runs land
        import threading
        for rid in rids:
            threading.Thread(target=store.watch_and_fuse, args=(case_id, rid), daemon=True).start()
        resp["watching"] = rids
    elif d.get("fuse"):                                 # fuse now
        g = store.fuse_case(case_id, trigger=store.TRIGGER_API_FUSE)
        resp.update({"fused": True, "entities": len(g.entities), "findings": len(g.findings)})
    return jsonify(resp)


@case_bp.route("/api/cases/quick", methods=["POST"])
def quick_case():
    """0 -> 1 in one call: create a case, attach runs, fuse, return the report."""
    d = request.get_json(silent=True) or {}
    name = (d.get("name") or "").strip()
    rids = d.get("run_ids") or []
    if not name or not rids:
        return jsonify({"error": "name and run_ids are required"}), 400
    tw = d.get("time_window") or {}
    from services import case_access
    cid = store.create_case(
        name, time_window={"start": tw.get("start"), "end": tw.get("end")} if tw else {},
        initial_access=d.get("initial_access_estimate") or d.get("initial_access"),
        min_severity=(d.get("min_severity") or "medium"), member_run_ids=_visible_runs(rids),
        created_by=(case_access.caller_row(session) or {}).get("username") or None)
    logs = []
    g = store.fuse_case(cid, log=lambda m, l="info": logs.append((l, m)),
                        trigger=store.TRIGGER_CASE_CREATED)
    return jsonify({
        "case_id": cid, "status": "fused", "entities": len(g.entities),
        "relationships": len(g.relationships), "findings": len(g.findings),
        "cross_host_findings": sum(1 for f in g.findings if f.kind == "cross_host"),
        "warnings": [m for lv, m in logs if lv == "warning"],
        "report_md": store.get_case(cid).get("report_md", "")})


def _after_analysis(case_id):
    """A Refusion by hand rebuilt the case: autopilot works it again, as after new data."""
    from services.fusion import autopilot
    autopilot.after_analysis(case_id)


@case_bp.route("/api/cases/<case_id>/fuse", methods=["POST"])
def fuse(case_id):
    if not store.get_case(case_id):            # as every sibling route: nothing is attempted
        return jsonify({"error": "case not found"}), 404
    logs = []
    g = store.fuse_case(case_id, log=lambda m, l="info": logs.append((l, m)),
                        trigger=store.TRIGGER_API_FUSE)
    _after_analysis(case_id)
    return jsonify({"case_id": case_id, "status": "fused",
                    "entities": len(g.entities), "relationships": len(g.relationships),
                    "findings": len(g.findings),
                    "cross_host_findings": sum(1 for f in g.findings if f.kind == "cross_host"),
                    "warnings": [m for l, m in logs if l == "warning"]})


@case_bp.route("/api/cases/<case_id>/rescan", methods=["POST"])
def rescan(case_id):
    """THE Case Analysis action: persist the config rail's variables (time window,
    severity, masking, included hosts, audience/branding/master-prompt) then re-correlate
    + regenerate the report/advisory/checklist."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    cfg = request.get_json(silent=True) or {}
    # FusionBusy -> 409 via the blueprint handler (_case_busy), which now covers every
    # route rather than this one alone. Rescan is the benign case: set_analysis_config
    # runs before the fuse, so the config the operator just saved IS persisted and a
    # retry re-fuses with it.
    # The UI names the button it came from; anything else is an API caller.
    _trigs = {"refusion": store.TRIGGER_MANUAL_REFUSION,
              "rescan_llm": store.TRIGGER_MANUAL_RESCAN}
    # The rail's settings are saved first: refused, if a colleague saved them since.
    # A Refusion pressed with the rail not on screen posts no settings: nothing to claim.
    stamp = None
    if set(cfg) - {"trigger", "version", "background"}:
        stamp, refused = _claim_edit(case_id, "config", cfg)
        if refused:
            return refused
    trig = _trigs.get(cfg.get("trigger"), store.TRIGGER_API_FUSE)
    if cfg.pop("background", False):
        # The page asks for this: a first re-fuse after a fusion code change re-maps every
        # row and outlived the proxy's 5-minute limit, so the page said "failed" while the
        # server finished (2026-12-17). Start it, answer at once; the page follows the case
        # Log to "Refusion complete" or a Refusion error. API callers that do not ask keep
        # the old answer-when-done behaviour.
        import threading
        from flask import copy_current_request_context

        @copy_current_request_context              # keeps who clicked, for the case Log
        def _run():
            try:
                store.rescan(case_id, cfg, trigger=trig)
                _after_analysis(case_id)
            except ValueError as e:
                if stamp:
                    store.release_edit(case_id, "config", stamp)
                store.log_case_event(case_id, "Refusion failed", "error", str(e)[:300])
            except store.FusionBusy:
                store.log_case_event(case_id, "Refusion · already running", "info",
                                     "a re-fuse of this case was already running; the settings "
                                     "are saved and the next Refusion uses them")
            except Exception as e:                 # noqa: BLE001 -- fuse_case logged it already
                print(f"[FUSION] background Refusion on {case_id}: {type(e).__name__}: {e}", flush=True)
        threading.Thread(target=_run, daemon=True, name=f"rescan-{case_id}").start()
        return jsonify({"case_id": case_id, "status": "started",
                        **({"version": stamp["v"]} if stamp else {})}), 202
    try:
        res = store.rescan(case_id, cfg, trigger=trig)
    except ValueError as e:
        if stamp:
            store.release_edit(case_id, "config", stamp)
        return jsonify({"error": str(e)}), 400
    _after_analysis(case_id)
    return jsonify({"case_id": case_id, "status": "rescanned", **res,
                    **({"version": stamp["v"]} if stamp else {})})


@case_bp.route("/api/cases/<case_id>/config", methods=["POST"])
def save_config(case_id):
    """Persist the config-rail settings WITHOUT re-fusing — the plain Save button.
    The settings take effect on the next Refusion / Rescan (LLM)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    cfg = request.get_json(silent=True) or {}
    stamp, refused = _claim_edit(case_id, "config", cfg)
    if refused:
        return refused
    saved = store.set_analysis_config(case_id, cfg)
    return jsonify({"case_id": case_id, "status": "saved", "saved": list(saved.keys()),
                    "version": stamp["v"]})


@case_bp.route("/api/cases/<case_id>/members", methods=["GET"])
def members(case_id):
    """Runs tagged to the case + host + included flag (legacy run-level picker)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "members": store.case_members(case_id)})


@case_bp.route("/api/cases/<case_id>/hosts", methods=["GET"])
def hosts(case_id):
    """Host identities in the fused data (endpoints + cloud accounts), deduped, with OS
    and excluded state — the source for the Hosts (include) picker."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "hosts": store.case_hosts(case_id)})


@case_bp.route("/api/cases/<case_id>/checklist", methods=["GET"])
def get_checklist(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "checklist": d.get("disposition_checklist") or []})


@case_bp.route("/api/cases/<case_id>/checklist/<item_id>", methods=["POST"])
def decide_checklist(case_id, item_id):
    """accept = customer confirms benign (dispositioned + re-fused); decline = keep."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    decision = (request.get_json(silent=True) or {}).get("decision", "accept")
    res = store.decide_checklist_item(case_id, item_id, decision)
    return (jsonify(res), 404) if res.get("error") else jsonify({"case_id": case_id, **res})


# ---- Identities: cross-infrastructure identity correlation ----
@case_bp.route("/api/cases/<case_id>/ai_cost", methods=["GET"])
def ai_cost(case_id):
    """What this case's AI calls cost (the ledger, services/llm_usage.py) and its
    AI budget (its own; none = no limit)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    from services import llm_usage
    out = llm_usage.case_summary(case_id)
    budget = llm_usage.case_budget(case_id)
    out.update(case_id=case_id, budget_usd=budget,
               used_pct=(round(100.0 * out["cost_usd"] / budget, 1) if budget else None))
    return jsonify(out)


@case_bp.route("/api/cases/<case_id>/identities", methods=["GET"])
def identities(case_id):
    """Candidate + confirmed identity links for the Identities tab (best-effort)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    res = store.identity_view(case_id)
    return (jsonify(res), 404) if res.get("error") == "not found" else jsonify(res)


@case_bp.route("/api/cases/<case_id>/identities/<link_id>", methods=["POST"])
def decide_identity(case_id, link_id):
    """Confirm / decline a candidate identity link. Persists across re-fusion."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = store.decide_identity_link(case_id, link_id, b.get("decision", "confirmed"),
                                     a_id=b.get("a_id"), b_id=b.get("b_id"),
                                     kind=b.get("kind"), reason=b.get("reason"))
    return (jsonify(res), 404) if res.get("error") else jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/identities/group", methods=["POST"])
def decide_identity_grp(case_id):
    """Confirm / decline a whole grouped relationship (all its member links)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = store.decide_identity_group(case_id, b.get("members") or [],
                                      b.get("decision", "confirmed"))
    return (jsonify(res), 404) if res.get("error") else jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/identities/verdict", methods=["POST"])
def identity_verdict(case_id):
    """Mark a person compromised / not compromised ("" clears).
    Body: {account_ids:[...], verdict, name?}."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = store.set_identity_verdict(case_id, b.get("account_ids"), b.get("verdict") or "",
                                     name=b.get("name") or "")
    return (jsonify(res), 400) if res.get("error") else jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/identities/account/split", methods=["POST"])
def split_identity_account(case_id):
    """Remove an account from its resolved person ('not this person')."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = store.split_account(case_id, b.get("account_id"))
    return (jsonify(res), 400) if res.get("error") else jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/identities/host/exclude", methods=["POST"])
def exclude_identity_host(case_id):
    """Remove a host from a person's operated-hosts."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = store.exclude_host(case_id, b.get("name"), b.get("host_id"))
    return (jsonify(res), 400) if res.get("error") else jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/identities/undo", methods=["POST"])
def undo_identity(case_id):
    """Undo any stored identity decision (merge / split / host-exclude / declined)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = store.undo_identity_decision(case_id, b.get("id"))
    return (jsonify(res), 404) if res.get("error") else jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/identities/link", methods=["POST"])
def manual_identity_link(case_id):
    """Manually link two entities (same_identity / operates). Persisted + applied on fuse."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    res = store.add_manual_identity_link(case_id, b.get("a_id"), b.get("b_id"),
                                         b.get("kind", "same_identity"))
    return (jsonify(res), 400) if res.get("error") else jsonify({"case_id": case_id, **res})


# The application runs a single backend process, as for case presence.
# Only completed exports survive as downloadable results for a short time.
_QUESTION_JOBS = {}
_QUESTION_LOCK = threading.Lock()


def _question_basis(d):
    """What a finished questionnaire was made from. The rest changes while people only look at the case, or when a
    questionnaire is made."""
    import hashlib
    import json
    from services.fusion import llm_sim
    skip = ("activity_log", "case_version", "it_question_exports", "org_questions_offer", "row_seen", "token_ab", "autopilot_runs")
    kept = {k: v for k, v in d.items() if k not in skip and (not k.startswith("report_") or k == "report_written_at")}
    # A card that waits changed nothing yet, and a questionnaire can itself make one.
    kept["case_actions"] = [a for a in d.get("case_actions") or [] if a.get("status") != "pending"]
    return hashlib.sha256(json.dumps([bool(llm_sim._llm_available()), kept], sort_keys=True, default=str).encode()).hexdigest()


def _question_file(key):
    """The finished questionnaire stays with the case: a restart or the next day is no reason to make it again."""
    import hashlib
    from services.fusion import case_files
    return os.path.join(case_files._dir(key[0]), "questionnaire-" + hashlib.sha256(repr(key).encode()).hexdigest()[:16] + ".json")


def _saved_questionnaire(key, basis):
    import json
    try:
        with open(_question_file(key), encoding="utf-8") as f:
            x = json.load(f)
        return x["result"] if x["basis"] == basis else None
    except (OSError, ValueError, KeyError):
        return None


def _save_questionnaire(key, basis, result):
    import json
    path = _question_file(key)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".new", "w", encoding="utf-8") as f:
            json.dump({"basis": basis, "result": result}, f)
        os.replace(path + ".new", path)
    except OSError as e:                                 # a full disk: the questionnaire is ready, only not kept
        print(f"[CASE] questionnaire of {key[0]} not saved: {e}", flush=True)


def _question_job(case_id, d):
    import secrets
    from services.fusion import intake, llm_sim
    me = _caller_name()
    lang = intake.language(d, request.args.get("lang"))
    scope = store._active_scope_id(d)
    key = (case_id, scope, lang)
    now = _time.monotonic()
    with _QUESTION_LOCK:
        for k, old in list(_QUESTION_JOBS.items()):
            if now - old.get("finished", now) > 8 * 3600:
                del _QUESTION_JOBS[k]
        if request.method == "GET":
            job = _QUESTION_JOBS.get(request.args.get("job"))
            if not job or job["key"][:2] != key[:2]:
                return jsonify(error="Questionnaire expired or case scope changed. Generate it again."), 404
            if job.get("error"):
                return jsonify(error=job["error"]), 409
        else:
            # Each opening of the window asks again: the finished one stays good until the case changes, and a new one
            # costs an AI review of the whole case.
            basis = _question_basis(d)
            same = lambda k: next((v for v in reversed(_QUESTION_JOBS.values()) if v["key"] == k      # noqa: E731
                                   and ("finished" not in v or v.get("result") and v["basis"] == basis)), None)
            job = same(key)
            saved = None if job else _saved_questionnaire(key, basis)
            if saved:
                job = dict(key=key, id=secrets.token_hex(16), start=now, basis=basis, result=saved, finished=now)
                _QUESTION_JOBS[job["id"]] = job
            # Without a model there is no search of the files to wait for.
            quick = request.args.get("quick") == "1" or not llm_sim._llm_available()
            if quick and not (job and job.get("result")):
                job = same((*key, "quick"))
            if not job and not quick:
                if len(_QUESTION_JOBS) >= 24:
                    done = [k for k, v in _QUESTION_JOBS.items() if "finished" in v]
                    if not done:
                        return jsonify(error="All questionnaire workers are busy. Try later."), 429
                    del _QUESTION_JOBS[done[0]]
                job = dict(key=key, id=secrets.token_hex(16), start=now, stage="Reading case data", basis=basis)
                _QUESTION_JOBS[job["id"]] = job

                def run():
                    def progress(stage):
                        with _QUESTION_LOCK:
                            job["stage"] = stage
                    try:
                        result = store.it_questions_export(case_id, lang=lang, progress=progress, author=me)
                        update = {"result": result}
                        _save_questionnaire(key, basis, result)
                    except ValueError as exc:
                        update = {"error": str(exc)}
                    except Exception:
                        update = {"error": "Questionnaire generation failed. Check the case log."}
                    with _QUESTION_LOCK:
                        job.update(update, finished=_time.monotonic())
                threading.Thread(target=run, daemon=True, name="case-questionnaire").start()
        if job and not job.get("result"):
            return jsonify(job=job["id"], stage=job["stage"], seconds=int(now-job["start"])), 202, {"Cache-Control": "no-store"}
    if not job:
        # The page to send at once: by the rules, in seconds. Kept, because each new page is a new round.
        try:
            result = store.it_questions_export(case_id, lang=lang, author=me, quick=True)
        except ValueError as e:
            return jsonify(error=str(e)), 409
        job = dict(key=(*key, "quick"), id=secrets.token_hex(16), start=now, basis=basis, result=result, finished=_time.monotonic())
        with _QUESTION_LOCK:
            _QUESTION_JOBS[job["id"]] = job
    page, name = job["result"]
    if request.args.get("text") == "1":
        from services.fusion import it_questions
        return Response(it_questions.as_text(page, lang), mimetype="text/plain", headers={"Cache-Control": "no-store"})
    return Response(page, mimetype="text/html", headers={"Cache-Control": "no-store",
                    "Content-Disposition": f'attachment; filename="{name}"'})


@case_bp.route("/api/cases/<case_id>/timeline/questions", methods=["GET", "POST"])
def timeline_questions_export(case_id):
    """The questions page for IT: one self-contained HTML (it_questions.py)."""
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    if not _chat_rights(d)[1]:
        return jsonify({"error": "An operator must request the AI questionnaire."}), 403
    if request.args.get("job") or (request.method == "POST" and request.args.get("background") == "1"):
        return _question_job(case_id, d)
    if request.method != "POST":
        return jsonify({"error": "Refresh Intact and generate the AI questionnaire from Chat."}), 405
    try:
        page, name = store.it_questions_export(case_id, lang=request.args.get("lang"))
    except ValueError as e:                  # nothing to ask: no empty page to send
        return jsonify({"error": str(e)}), 409
    return Response(page, mimetype="text/html",
                    headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="{name}"'})


@case_bp.route("/api/cases/<case_id>/timeline/questions/import", methods=["POST"])
def timeline_questions_import(case_id):
    """An answered questions page back from IT. ?dry=1 only says what it would write."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    f = request.files.get("file")
    raw = f.read(5_000_001) if f else request.stream.read(5_000_001)   # never the whole body first
    if len(raw) > 5_000_000:
        return jsonify({"error": "the file is too large for a questions page"}), 400
    dry = request.args.get("dry") in ("1", "true")
    try:
        res = store.it_questions_import(case_id, raw.decode("utf-8", "replace"), apply=not dry)
    except (ValueError, TypeError, RecursionError) as e:
        return jsonify({"error": f"not a usable answers file: {e}"[:300]}), 400
    # The store wrote its own Log line; a dry run wrote nothing and must not look like it did.
    flask_g.case_logged = True
    if dry:
        flask_g.case_version_bumped = True
    return jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/timeline/validate", methods=["POST"])
def timeline_validate(case_id):
    """Triage a timeline entry: true_positive / false_positive / known / pending
    (the old real / not_real / known_it are still accepted). Reversible — any
    transition is allowed; false_positive/known suppress, true_positive/pending un-suppress."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    # A cross-host group header sends every row it holds; each still gets its
    # own verdict record (store.validate_timeline_many).
    many = b.get("finding_ids")
    fid = (b.get("finding_id") or "").strip()
    batch = b.get("items")
    if not (isinstance(batch, list) and batch) and not (isinstance(many, list) and many) and not fid:
        return jsonify({"error": "finding_id required"}), 400
    status = b.get("status", "true_positive")
    if isinstance(batch, list) and batch:
        # The Timeline's held burst of clicks: [{finding_id, status, title}], one re-fuse.
        many, status = [str((x or {}).get("finding_id")) for x in batch], "(batch)"
    store.TRIAGE_FUSE_IN_BACKGROUND.on = True     # answer once saved; re-fuse after (store._triage_fuse)
    try:
        if isinstance(batch, list) and batch:
            res = store.validate_timeline_batch(case_id, batch, b.get("notes", ""))
        elif isinstance(many, list) and many:
            res = store.validate_timeline_many(case_id, many, status, b.get("notes", ""))
        else:
            res = store.validate_timeline(case_id, fid, status, b.get("notes", ""))
    except store.FusionBusy:
        # The verdicts ARE saved and the fuse in flight runs again for them
        # (_FUSE_OWED): the blueprint handler's 409 "busy", not "NOT saved" (2026-12-14).
        raise
    except Exception as e:                                    # noqa: BLE001
        # A verdict that did not save is said in the case Log (2026-10-21), not only
        # in a toast the operator may miss: the Log is the case's record of review.
        what = ", ".join(str(x) for x in (many or [fid])[:5]) + (" …" if len(many or []) > 5 else "")
        why = f"{type(e).__name__}: {e}"[:300]
        store.log_case_event(case_id, "Timeline · validation", "error", f"{what} — {status} NOT saved: {why}")
        flask_g.case_logged = True             # one line, not a second "failed" from the audit hook
        return jsonify({"error": f"not saved: {why}"}), 500
    finally:
        store.TRIAGE_FUSE_IN_BACKGROUND.on = False
    if (res or {}).get("error"):
        store.log_case_event(case_id, "Timeline · validation", "error",
                             f"{fid} — {status} NOT saved: {res['error']}")
        return jsonify({"case_id": case_id, **res}), 400
    return jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/timeline/seen", methods=["POST"])
def timeline_seen(case_id):
    """"Mark seen" on a group: its new rows / new activity are acknowledged."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    ids = b.get("finding_ids")
    if not isinstance(ids, list) or not ids:
        return jsonify({"error": "finding_ids required"}), 400
    return jsonify({"case_id": case_id, **store.ack_rows(case_id, ids)})


_MANUAL_SEVERITIES = ("informational", "low", "medium", "high", "critical")


def _iso_time_ok(ts):
    from datetime import datetime
    try:
        datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith(("Z", "z")) else ts)
        return True
    except ValueError:
        return False


@case_bp.route("/api/cases/<case_id>/timeline/event", methods=["POST"])
def timeline_add_event(case_id):
    """Add a manual timeline event (IT-known activity, an out-of-band fact, etc.)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    if not (b.get("title") or "").strip():
        return jsonify({"error": "title required"}), 400
    # Severity lands in a class="chip c-<severity>" on every page that shows the
    # event: anything but the five levels was a stored-markup vector (E-029).
    sev = str(b.get("severity") or "informational").strip().lower()
    if sev not in _MANUAL_SEVERITIES:
        return jsonify({"error": "severity must be one of: " + ", ".join(_MANUAL_SEVERITIES)}), 400
    # A free-text time ('not-a-date') was stored as-is and drawn as 'not-a-dateZ'.
    ts = str(b.get("ts") or "").strip()
    if ts and not _iso_time_ok(ts):
        return jsonify({"error": "time must be ISO-8601, e.g. 2026-06-20T14:05"}), 400
    res = store.add_manual_timeline_event(case_id, {**b, "severity": sev, "ts": ts})
    return jsonify({"case_id": case_id, "event": res})


@case_bp.route("/api/cases/<case_id>/timeline/event/<event_id>", methods=["DELETE"])
def timeline_delete_event(case_id, event_id):
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    res = store.delete_manual_timeline_event(case_id, event_id)
    return jsonify({"case_id": case_id, **res})


@case_bp.route("/api/cases/<case_id>/report", methods=["GET"])
def report(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "report_md": d.get("report_md") or "",
                    "audience": d.get("audience", "both"),
                    "report_altitude": d.get("report_altitude") or "auto",
                    "customer_name": d.get("customer_name", ""), "tlp": d.get("tlp", "AMBER"),
                    "has_logo": bool(d.get("customer_logo_b64")),
                    "master_prompt": d.get("master_prompt", "")})


_LOGO_MAX_B64_BYTES = 2 * 1024 * 1024      # ~1.5 MB of image; a cover logo
_LOGO_DATA_URL_RE = re.compile(
    r'^data:image/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/\r\n]+={0,2}$')


def _validate_logo_data_url(value: str):
    """Return an operator-facing error string, or None when the logo is fine.

    SVG is rejected on purpose even though it is an image: it can carry script
    and external references. Inert under the renderer's data-only fetcher, but
    there is no reason to store it, and the report is a customer deliverable.
    """
    if len(value) > _LOGO_MAX_B64_BYTES:
        return (f"customer_logo_b64 is {len(value) // 1024} KB; the limit is "
                f"{_LOGO_MAX_B64_BYTES // 1024} KB. Use a smaller cover logo.")
    if value.lower().startswith('data:image/svg'):
        return ("SVG logos are not accepted — they can carry script. Use PNG, "
                "JPEG, GIF or WebP.")
    if not _LOGO_DATA_URL_RE.match(value):
        return ("customer_logo_b64 must be an embedded image data URL, e.g. "
                "'data:image/png;base64,<...>'. Remote and local file "
                "references are not fetched when the report is rendered.")
    return None


@case_bp.route("/api/cases/<case_id>/branding", methods=["POST"])
def set_branding(case_id):
    """Set report branding/options: customer_name, customer_logo_b64, tlp, audience, language."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}

    # The logo is interpolated into an <img src> in the HTML report, so it
    # has to be an EMBEDDED image and nothing else. Unvalidated, a value like
    # "file:///etc/passwd" or an internal http:// URL was stored, and whoever
    # opens the report would fetch it. This check is the only thing stopping
    # that, and the operator finds out when they set the logo.
    logo = b.get("customer_logo_b64")
    if logo is not None and str(logo).strip():
        err = _validate_logo_data_url(str(logo).strip())
        if err:
            return jsonify({"error": err}), 400

    saved = store.set_branding(
        case_id, customer_name=b.get("customer_name"),
        customer_logo_b64=b.get("customer_logo_b64"), tlp=b.get("tlp"),
        audience=b.get("audience"), language=b.get("language"))
    return jsonify({"case_id": case_id, "saved": saved})


@case_bp.route("/api/cases/<case_id>/report", methods=["POST"])
def regenerate_report(case_id):
    """Re-narrate the report (+ advisory) at the chosen audience, applying the
    operator master-prompt.

    The deterministic path (no LLM) is fast and answers synchronously, same as
    always. The LLM path (`use_llm: true`, the Regenerate report button) starts
    a BACKGROUND generation and returns immediately (202) — measured live at
    5:29 for a real case across two sequential LLM calls, well past nginx's
    300s /api/ read timeout, which was killing the operator's connection while
    the backend kept working underneath unseen. The frontend polls
    GET /api/cases/<id> (info.report_generating) and refreshes on its own when
    it flips back to false; the Analysis-tab banner already explains a failure
    if that's what happened, so this route doesn't need a separate error path
    for it."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    use_llm = bool(b.get("use_llm"))
    if not use_llm:
        res = store.regenerate_report(case_id, audience=b.get("audience"), use_llm=False)
        return jsonify({"case_id": case_id, **res})
    if b.get("force"):
        # The analyst's "Force regenerate" on a report that looks stuck: stop
        # waiting for the attempt in flight (its late answer is discarded, its
        # lock replaced) and start a new one. Never automatic — a click.
        store._retire_generation(
            case_id, "Report · stopped by the analyst (Force regenerate)",
            "stopped waiting for the attempt in progress — its answer is thrown away "
            "if it ever arrives; a new report is being generated")
    try:
        res = store.regenerate_report_async(case_id, audience=b.get("audience"), use_llm=True,
                                            by=_caller_name(), fresh=bool(b.get("fresh")))
    except store.ReportGenerationBusy as e:
        # A NORMAL collision (a double-click, or the operator switching tabs and
        # clicking again) — not a failure, so it's logged as one, matching
        # _case_busy's framing below. The generic after_request hook steps aside
        # for any "busy": true 409 so this doesn't ALSO get logged as "failed".
        store.log_case_event(case_id, "Regenerate report", "warning",
                             "deferred — a report is already being generated for "
                             "this case; it will refresh on its own when ready",
                             code=409)
        return jsonify({"error": str(e), "busy": True,
                        "by": (store.get_case(case_id) or {}).get("report_generating_by")}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 404
    # "offline": no route to the provider, so the report was already written here
    return jsonify({"case_id": case_id, **res}), (200 if res.get("status") == "offline" else 202)


@case_bp.route("/api/cases/<case_id>/synthesize", methods=["POST"])
def synthesize(case_id):
    """Compress the case chat into the master-prompt steering brief (needs a real LLM)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    b = request.get_json(silent=True) or {}
    if b.get("master_prompt") is not None:                 # hand-set (no LLM needed)
        store.set_master_prompt(case_id, b["master_prompt"])
        return jsonify({"case_id": case_id, "master_prompt": b["master_prompt"]})
    try:
        mp = store.synthesize_master_prompt(case_id)
        return jsonify({"case_id": case_id, "master_prompt": mp})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:                                  # LLM unavailable, etc.
        return jsonify({"error": f"synthesis failed: {e}"}), 503


@case_bp.route("/api/cases/<case_id>/report/download", methods=["GET"])
def report_download(case_id):
    """Branded engagement-style markdown (cover + body)."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    md = store.engagement_markdown(case_id)
    return Response(md, mimetype="text/markdown",
                    headers={"Content-Disposition":
                             f'attachment; filename="{_report_filename(store.get_case(case_id), "md")}"'})


@case_bp.route("/api/cases/<case_id>/report/download/html", methods=["GET"])
def report_download_html(case_id):
    """The branded report as one self-contained HTML file (pictures embedded)."""
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    from services.engagement.pdf import render_engagement_html
    html = render_engagement_html(store.engagement_markdown(case_id, pictures="embed"), case_id,
                                  logo_b64=d.get("customer_logo_b64") or "")
    return Response(html, mimetype="text/html",
                    headers={"Content-Disposition": f'attachment; filename="{_report_filename(d, "html")}"'})


@case_bp.route("/api/cases/<case_id>/reports/<rid>", methods=["GET"])
def kept_report(case_id, rid):
    """One report from the case's history (its Markdown), to view on the page."""
    d = store.get_case(case_id)
    item = next((x for x in _report_history.history(d or {}) if x["id"] == rid), None)
    md = _report_history.read(case_id, rid) if item else None
    if not md:
        return jsonify({"error": "no such report"}), 404
    return jsonify({**item, "report_md": md})


@case_bp.route("/api/cases/<case_id>/reports/<rid>/download", methods=["GET"])
def kept_report_download(case_id, rid):
    """?fmt=html | md — a report from the history, like the current one's downloads."""
    d = store.get_case(case_id)
    item = next((x for x in _report_history.history(d or {}) if x["id"] == rid), None)
    md = _report_history.read(case_id, rid) if item else None
    if not md:
        return jsonify({"error": "no such report"}), 404
    fmt = request.args.get("fmt", "html")
    if fmt not in ("html", "md"):
        return jsonify({"error": "fmt must be html or md"}), 400
    # "IntactAI Incident Report - <case> - 2026-09-29 1012": WHEN it was written,
    # not today's date (and the old stage / type, for a report kept from then)
    lab = "" if item["label"] == "Report" else f" - {item['label']}"
    base = (_report_filename(d, "x")[:-2].rsplit(" - ", 1)[0]
            + f"{lab} - {str(item['at'])[:16].replace('T', ' ').replace(':', '')}")
    if fmt == "md":
        return Response(store.engagement_markdown(case_id, body=md), mimetype="text/markdown",
                        headers={"Content-Disposition": f'attachment; filename="{base}.md"'})
    body = store.engagement_markdown(case_id, pictures="embed", body=md)
    from services.engagement.pdf import render_engagement_html
    return Response(render_engagement_html(body, case_id, logo_b64=d.get("customer_logo_b64") or ""),
                    mimetype="text/html", headers={"Content-Disposition": f'attachment; filename="{base}.html"'})


@case_bp.route("/api/cases/<case_id>/reports/<rid>", methods=["DELETE"])
def delete_kept_report(case_id, rid):
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    res = _report_history.delete(case_id, rid)
    return jsonify(res), (404 if res.get("error") else 200)


@case_bp.route("/api/cases/<case_id>/graph", methods=["GET"])
def graph(case_id):
    d = store.get_case(case_id)
    if not d:                                  # was 200 with an empty graph (QA G-071)
        return jsonify({"error": "case not found"}), 404
    g = store.load_graph(case_id)   # reads the sidecar (falls back to legacy inline)
    # Is a member still importing? An offline-collector upload / live hunt runs
    # ASYNChronously and can take minutes to pull its rows. Before this flag the
    # case view auto-fused whatever was present — so viewing mid-import showed a
    # blank/partial graph with no explanation and read as "fusion is broken"
    # (reported 2026-07-26). Surface it so the UI can say "importing…" and the
    # operator knows to wait + refresh rather than assume failure.
    import_in_progress = False
    try:
        for rid in store._members_for_case(case_id, d) or []:
            run = store._ws().get_automation_run(rid)
            if run and run.get("status") in ("running", "pending"):
                import_in_progress = True
                break
    except Exception:
        import_in_progress = False
    # Auto-populate: if the case has member runs but no graph has been built yet
    # (e.g. right after an offline import), fuse once on first view so Case
    # Analysis isn't blank. A non-empty cached graph is returned as-is (fast).
    if not g.entities and store._members_for_case(case_id, d):
        try:
            g = store.fuse_case(case_id, trigger=store.TRIGGER_AUTOMATIC_FIRST_VIEW)
        except store.FusionBusy:
            pass          # already fusing — the caller re-reads once it finishes
        except Exception as e:
            # stderr only used to hide this entirely from the operator; the case log
            # is where they are actually looking when the view comes up empty.
            store.log_case_event(case_id, "Refusion failed", "error",
                                 f"first-view automatic fuse failed — "
                                 f"{type(e).__name__}: {e}")
            print(f"[CASE] on-view fuse failed for {case_id}: {e}", flush=True)
    return jsonify({"case_id": case_id, "fusion_graph": g.to_dict(),
                    "import_in_progress": import_in_progress})


@case_bp.route("/api/cases/<case_id>/timeline", methods=["GET"])
def timeline(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    # each row carries finding_id + validation status (true_positive/false_positive/known/pending)
    tl = store.get_timeline(case_id)
    # The header's counts ride along (cached per fuse, scope_counts): a verdict
    # re-fuses the case, and the statbar kept "3 findings" after an FP (QA E-032).
    return jsonify({"case_id": case_id, "timeline": tl,
                    "counts": store.scope_counts(case_id, d)})


@case_bp.route("/api/cases/<case_id>/finding/<path:finding_id>", methods=["GET"])
def finding_detail(case_id, finding_id):
    """On-demand per-occurrence detail for one timeline finding (clicked row). Keeps the
    timeline table lean — detail is fetched only when needed."""
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    det = store.get_finding_detail(case_id, finding_id)
    if det is None:
        return jsonify({"error": "case not found"}), 404
    return jsonify(det)


@case_bp.route("/api/cases/<case_id>/chat", methods=["POST"])
def chat(case_id):
    """{question, thread?}: ask in your own chat, or -- the case owner and Admins --
    in a colleague's (stored with your name; the model's history is that thread)."""
    d = request.get_json(silent=True) or {}
    q = (d.get("question") or d.get("message") or "").strip()
    if not q:
        return jsonify({"error": "question required"}), 400
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    me, may_ask, may_take_over = _chat_rights(det)
    thread = str(d.get("thread") or me)
    if thread == store.EARLIER_CHAT:
        return jsonify({"error": "the earlier chat is read-only — ask in your own chat"}), 400
    if not may_ask or (thread != me and not may_take_over):
        return jsonify({"error": "only the case owner or an Admin can continue a colleague's chat"}), 403
    key = (thread, me)
    with _LIVE_LOCK:
        _ASKING.setdefault(case_id, {})[key] = _time.monotonic()
    from services.fusion import llm_sim as _llm_sim
    try:
        ans = store.chat_case(case_id, q, user=me, thread=thread)
    except _llm_sim.ChatEscalate as esc:
        # The model judged it a broad question: the lead agent takes the analyst's own
        # words (its answer and cards land in this thread); the page follows its progress.
        # With the chat's own reading beside them: a follow-up ("do the same for the
        # other host") meant nothing to the lead without the thread it came from (audit
        # 2026-12-20). esc.question is back in real values (llm_sim.ChatEscalate).
        lead_q = q
        if esc.question and str(esc.question).strip() and str(esc.question).strip() != q.strip():
            lead_q = f"{q}\n\n(As the chat read it in this conversation: {str(esc.question).strip()[:1500]})"
        from services.fusion import agents
        rid = agents.new_run_id()
        import threading as _th
        _th.Thread(target=_deep_run, args=(case_id, rid, lead_q, me, thread), daemon=True,
                   name=f"deep-{case_id}").start()
        return jsonify({"case_id": case_id, "thread": thread, "deep_run_id": rid}), 202
    finally:
        with _LIVE_LOCK:
            (_ASKING.get(case_id) or {}).pop(key, None)
    from services.fusion import actions
    # The cards this answer proposed (services/fusion/actions.py): applied only on the analyst's Apply.
    return jsonify({"case_id": case_id, "answer": ans, "thread": thread,
                    "actions": actions.turn_proposals()})


def _chat_payload(case_id, det):
    """One case conversation with the caller’s current permissions."""
    import hashlib
    import json as _json
    me, may_ask, may_take_over = _chat_rights(det)
    from services.fusion import image_review
    vision = image_review.provider(det) if may_ask else ""
    messages = store.shared_chat(det)
    asking = sorted({name for names in _asking_now(case_id).values() for name in names})
    # The single legacy response slot uses the caller's write target. The messages
    # and the list of participants are identical for every reader of the case.
    out = [{"user": me, "label": "Case chat", "messages": messages,
            "asking": bool(asking), "asking_by": asking, "can_write": may_ask, "can_clear": False}]
    # The page redraws only when this changes (it polls every few seconds).
    version = hashlib.sha256(_json.dumps(out, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return {"case_id": case_id, "threads": out, "me": me, "version": version, "vision": vision,
            "here": _seen(case_id, me),
            "messages": messages}


@case_bp.route("/api/cases/<case_id>/chat", methods=["GET"])
def chat_history(case_id):
    """The persisted conversation, so the chat survives a refresh -- every analyst's
    thread, and whose turn is running. `?since=<version>` answers {unchanged} when
    nothing moved, so the poll costs nothing to draw."""
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    out = _chat_payload(case_id, det)
    if request.args.get("since") and request.args.get("since") == out["version"]:
        return jsonify({"case_id": case_id, "unchanged": True, "version": out["version"],
                        "here": out["here"], "me": out["me"]})
    return jsonify(out)


@case_bp.route("/api/cases/<case_id>/chat", methods=["DELETE"])
def chat_clear(case_id):
    """{thread?}: your own chat; the case owner and Admins may clear any."""
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    me, may_ask, may_take_over = _chat_rights(det)
    thread = str((request.get_json(silent=True) or {}).get("thread") or request.args.get("thread") or me)
    if not may_ask or (thread != me and not may_take_over):
        return jsonify({"error": "only the case owner or an Admin can clear a colleague's chat"}), 403
    return jsonify({"case_id": case_id, **store.clear_chat(case_id, thread)})


@case_bp.route("/api/cases/<case_id>/dispositions", methods=["GET"])
def dispositions(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "dispositions": d.get("dispositions") or []})


@case_bp.route("/api/cases/<case_id>/metrics", methods=["GET"])
def metrics(case_id):
    d = store.get_case(case_id)
    if not d:
        return jsonify({"error": "case not found"}), 404
    return jsonify({"case_id": case_id, "token_ab": d.get("token_ab") or {},
                    "llm_enabled": _llm_enabled()})


@case_bp.route("/api/cases/<case_id>/actions", methods=["GET"])
def case_actions(case_id):
    """The case's actions: what the chat proposed (pending), and what was applied,
    rejected or undone, newest last. ?status=pending&thread=<user> narrow it."""
    from services.fusion import actions
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    acts = actions.list_actions(det, status=request.args.get("status") or None,
                                thread=request.args.get("thread") or None)
    if request.args.get("review") == "1":
        me, may_ask, take_over = _chat_rights(det)
        g = store.view_graph(case_id, det)               # reasons in plain words, older cards too
        acts = [dict(a, why=actions._plain_why(g, a.get("why")),
                     can_decide=bool(may_ask and (take_over or a.get("origin") == "autopilot"
                                                  or a.get("for_user") in (me, "autopilot")))) for a in acts]
    return jsonify({"case_id": case_id, "actions": acts, "total": len(acts)})


def _action_rights(det, act):
    """Your own chat's actions; the case owner and Admins may decide a colleague's.
    Autopilot's are nobody's own: any Operator on the case decides and undoes them,
    or its changes could be seen and undone only by the owner (review 2026-12-20)."""
    me, may_ask, may_take_over = _chat_rights(det)
    mine = (act or {}).get("for_user") in (me, "autopilot") or (act or {}).get("origin") == "autopilot"
    return may_ask and (mine or may_take_over), me


@case_bp.route("/api/cases/<case_id>/actions/<action_id>/decide", methods=["POST"])
def decide_case_action(case_id, action_id):
    """{decision: apply|reject}: the analyst's answer to a proposed action."""
    from services.fusion import actions
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    act = actions.get_action(det, action_id)
    if not act:
        return jsonify({"error": "no such action"}), 404
    ok, me = _action_rights(det, act)
    if not ok:
        return jsonify({"error": "only the analyst it was proposed to, the case owner or an Admin can decide it"}), 403
    store.TRIAGE_FUSE_IN_BACKGROUND.on = True     # a verdict answers once saved; re-fuse after
    b = request.get_json(silent=True) or {}
    try:
        res = actions.decide(case_id, action_id, b.get("decision"), user=me, verdict=b.get("verdict") or None)
    except actions.ActionError as e:
        return jsonify({"error": str(e)}), 409
    finally:
        store.TRIAGE_FUSE_IN_BACKGROUND.on = False
    return jsonify({"case_id": case_id, "action": res})


@case_bp.route("/api/cases/<case_id>/actions/<action_id>/evidence", methods=["GET"])
def case_action_evidence(case_id, action_id):
    """What a card rests on, before it is decided: its rows in words, pictures of their source
    records, and what speaks against it (decision_evidence.context)."""
    from services.fusion import actions, decision_evidence
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    act = actions.get_action(det, action_id)
    if not act:
        return jsonify({"error": "no such action"}), 404
    return jsonify({"case_id": case_id, "action_id": action_id, **decision_evidence.context(case_id, det, act)})


@case_bp.route("/api/cases/<case_id>/actions/<action_id>/undo", methods=["POST"])
def undo_case_action(case_id, action_id):
    """Put back what an applied action changed."""
    from services.fusion import actions
    det = store.get_case(case_id)
    if not det:
        return jsonify({"error": "case not found"}), 404
    act = actions.get_action(det, action_id)
    if not act:
        return jsonify({"error": "no such action"}), 404
    ok, me = _action_rights(det, act)
    if not ok:
        return jsonify({"error": "only the analyst who applied it, the case owner or an Admin can undo it"}), 403
    store.TRIAGE_FUSE_IN_BACKGROUND.on = True
    try:
        res = actions.undo(case_id, action_id, user=me)
    except actions.ActionError as e:
        return jsonify({"error": str(e)}), 409
    finally:
        store.TRIAGE_FUSE_IN_BACKGROUND.on = False
    return jsonify({"case_id": case_id, "action": res})


@case_bp.route("/api/cases/<case_id>/disposition", methods=["POST"])
def disposition(case_id):
    """Operator triage: mark a finding/entity benign (IT/employee/etc) -> suppressed +
    annotated on re-fuse. The structured path alongside the chat-driven one."""
    d = request.get_json(silent=True) or {}
    target = (d.get("target") or "").strip()
    if not target:
        return jsonify({"error": "target (finding_id or entity_id) required"}), 400
    if not store.get_case(case_id):
        return jsonify({"error": "case not found"}), 404
    store.TRIAGE_FUSE_IN_BACKGROUND.on = True     # answer once saved; re-fuse after (store._triage_fuse)
    try:
        disp = store.set_disposition(
            case_id, target, verdict=(d.get("verdict") or "benign"),
            attribution=(d.get("attribution") or "it_admin"), reason=(d.get("reason") or ""),
            scope=(d.get("scope") or "case"), by=_caller_name())
    finally:
        store.TRIAGE_FUSE_IN_BACKGROUND.on = False
    return jsonify({"case_id": case_id, "disposition": disp, "refusing": True})


