"""Case actions: every change an analyst can make to a case, as one list.

The chat proposes a change, the analyst applies it (or rejects it), and it can be
undone -- the same function the Timeline, Risk and Identities buttons call does the
work, so a change made from the chat is the change those buttons make. Never the
model: a proposal is only stored, and only an analyst's Apply runs it.

  propose(...)   validate the arguments against the case, store a PENDING action
                 with a preview (before -> after, and what it changes)
  decide(...)    apply or reject a pending action, once (under the run lock)
  undo(...)      put back what an applied action changed

Stored on the case row (details["case_actions"]), newest last, capped. Each action:
  {id, action, args, title, preview, why, status, proposed_by, origin, thread,
   created_at, decided_by, decided_at, undo, result}
status: pending -> applied | rejected; applied -> undone.

Read actions (search, evidence, pivot ...) stay in investigate._tool: they change
nothing, so they need no record.
"""
from __future__ import annotations

import contextvars
import threading

from . import keys

ACTIONS_CAP = 200
FOLLOW_UP_MAX = 5                 # hosts proposed for a check after one is marked compromised
COMPROMISED = ("compromised", "isolated")

_PENDING, _APPLIED, _REJECTED, _UNDONE = "pending", "applied", "rejected", "undone"
# Sent to the organisation to validate: the next questions round asks it, and their answer
# decides the card (store.it_questions_import) -- no second review (2026-12-21).
_ASKED = "asked"
VERDICTS = ("true_positive", "false_positive", "known")
# What cannot be put back (each one's revert says why): the card offers no Undo for them.
NO_UNDO = frozenset({"run_collection", "run_hunt", "collect_artifact", "refusion", "rescan_llm",
                     "regenerate_report", "mark_seen", "delete_scope", "containment_collect_memory", "collect_timeline"})
# Collections and hunts: their card says so (the UI's badge).
COLLECTS = frozenset({"run_collection", "run_hunt", "collect_artifact", "containment_collect_memory", "collect_timeline"})


class ActionError(ValueError):
    """The action cannot be proposed or decided as asked (shown to the analyst/model as is)."""


def _store():
    from . import store                  # store imports this module's callers: import late
    return store


# --- resolving what the analyst or the model named --------------------------------

def _host(g, name) -> tuple:
    """(asset id, label) for a host named by id or (any case/DNS form of) its name."""
    n = str(name or "").strip()
    if not n:
        raise ActionError("name the host")
    if n.startswith("asset:") and n in g.entities:
        return n, g.entities[n].label
    want = keys.norm_host(n)
    hits = [(e.id, e.label) for e in g.entities.values()
            if e.type == "asset" and e.label and keys.norm_host(e.label) == want]
    if len(hits) != 1:
        raise ActionError(f"no single host named '{n}' in this case" if not hits
                          else f"'{n}' names {len(hits)} hosts: use the host id")
    return hits[0]


def _finding(g, fid):
    fid = str(fid or "").strip()
    f = next((f for f in g.findings if f.id == fid or fid in (f.aliases or [])), None)
    if f is None:
        raise ActionError(f"no finding '{fid}' in this case")
    return f


def _accounts(g, name) -> tuple:
    """(account ids, shown name) for an account named by id, DOMAIN\\user or user."""
    n = str(name or "").strip()
    if not n:
        raise ActionError("name the account")
    if n.startswith("account:") and n in g.entities:
        return [n], g.entities[n].label
    low = n.lower()
    short = low.split("\\")[-1].split("@")[0]
    ids = [e.id for e in g.entities.values() if e.type == "account" and e.label
           and (e.label.lower() == low or e.label.lower().split("\\")[-1].split("@")[0] == short)]
    if not ids:
        raise ActionError(f"no account '{n}' in this case")
    return sorted(ids), n


def _tl_status(d, fid) -> str:
    """The Timeline verdict a finding has now (what Undo puts back)."""
    for v in d.get("timeline_validations") or []:
        if v.get("finding_id") == fid:
            return v.get("status") or "pending"
    for x in d.get("dispositions") or []:
        if x.get("target") == fid and x.get("verdict") == "benign":
            return "known" if x.get("attribution") in ("it_admin", "known") else "false_positive"
    return "pending"


def _risk_row(g, d, asset_id, status=None):
    """The host's Risk row, as it is now or with `status` set instead."""
    from . import render
    st = _store()
    saved = getattr(g, "host_status_ids", None)
    try:
        cur = dict(st.host_statuses(d))
        if status is not None:
            cur[asset_id] = status
            if not status:
                cur.pop(asset_id, None)
        g.host_status_ids = cur
        rows = render.risk_table(g, window=st.view_window(d), min_severity=d.get("min_severity") or "informational")
        return next((r for r in rows if r.get("client_id") == asset_id), None)
    except Exception:                                    # noqa: BLE001 -- a preview, never a failure
        return None
    finally:
        g.host_status_ids = saved


def _risk_text(r) -> str:
    return f"{r['severity']} {r['risk_score']}" if r else "not ranked"


# --- the actions ------------------------------------------------------------------
# Each: prepare(case_id, d, g, args) -> (args as stored, title, preview rows, undo
# payload), apply(case_id, args) -> result, revert(case_id, undo) -> result.

def _prep_host(case_id, d, g, a):
    aid, label = _host(g, a.get("host"))
    status = str(a.get("status") or "").strip().lower()
    st = _store()
    if status and status not in st.HOST_STATUSES:
        raise ActionError(f"status must be one of: {', '.join(st.HOST_STATUSES)} (or empty to clear)")
    before = st.host_statuses(d).get(aid, "")
    if before == status:
        raise ActionError(f"{label} is already {status or 'without a status'}")
    rows = [("Host status", before or "none", status or "none"),
            ("Risk", _risk_text(_risk_row(g, d, aid)), _risk_text(_risk_row(g, d, aid, status)))]
    if status in COMPROMISED:
        rows.append(("Stories", "", f"{label}'s steps count as attacker activity"))
    return ({"host": aid, "host_label": label, "status": status},
            f"Mark host {label} {status}" if status else f"Clear the status of {label}",
            rows, {"status": before})


def _apply_host(case_id, a):
    return _store().set_host_status(case_id, a["host"], a["status"])


def _revert_host(case_id, a, undo):
    return _store().set_host_status(case_id, a["host"], undo.get("status") or "")


def _prep_verdict(case_id, d, g, a):
    st = _store()
    f = _finding(g, a.get("finding_id"))
    status = st._TL_LEGACY.get(a.get("status"), a.get("status"))
    if status not in st._TL_STATES:
        raise ActionError(f"verdict must be one of: {', '.join(st._TL_STATES)}")
    before = _tl_status(d, f.id)
    if before == status:
        raise ActionError(f"'{f.title}' is already {status}")
    effect = ("out of risk and the stories" if status in ("false_positive", "known")
              else "counted in risk and the stories")
    return ({"finding_id": f.id, "title": f.title, "status": status, "notes": str(a.get("notes") or "")[:500]},
            f"Verdict: {f.title}", [("Timeline verdict", before, status),
                                     ("Effect", "", f"{effect}; the case is re-analysed")],
            {"status": before})


def _apply_verdict(case_id, a):
    return _store().validate_timeline(case_id, a["finding_id"], a["status"], a.get("notes") or "")


def _revert_verdict(case_id, a, undo):
    return _store().validate_timeline(case_id, a["finding_id"], undo.get("status") or "pending",
                                      "undone from the chat's action list")


def _prep_identity(case_id, d, g, a):
    st = _store()
    ids, name = _accounts(g, a.get("account"))
    verdict = str(a.get("verdict") or "").strip().lower().replace(" ", "_")
    if verdict and verdict not in st.IDENTITY_VERDICTS:
        raise ActionError(f"verdict must be one of: {', '.join(st.IDENTITY_VERDICTS)} (or empty to clear)")
    prev = st._identity_verdict_for(d.get("identity_verdicts") or [], ids)
    before = (prev or {}).get("verdict", "") if isinstance(prev, dict) else (prev or "")
    if before == verdict:
        raise ActionError(f"{name} is already {verdict or 'without a verdict'}")
    shown = st.IDENTITY_VERDICTS.get(verdict, "none")
    return ({"accounts": ids, "name": name, "verdict": verdict},
            f"Mark {name} {shown}", [("Identity verdict", st.IDENTITY_VERDICTS.get(before, "none"), shown),
                                     ("Accounts", "", ", ".join(ids[:5]) + (" …" if len(ids) > 5 else ""))],
            {"verdict": before})


def _apply_identity(case_id, a):
    return _store().set_identity_verdict(case_id, a["accounts"], a["verdict"], a.get("name") or "")


def _revert_identity(case_id, a, undo):
    return _store().set_identity_verdict(case_id, a["accounts"], undo.get("verdict") or "", a.get("name") or "")


_SEVERITIES = ("informational", "low", "medium", "high", "critical")


def _prep_event(case_id, d, g, a):
    title = str(a.get("title") or "").strip()[:300]
    if not title:
        raise ActionError("the event needs a title")
    sev = str(a.get("severity") or "informational").strip().lower()
    if sev not in _SEVERITIES:
        raise ActionError("severity must be one of: " + ", ".join(_SEVERITIES))
    ts = str(a.get("ts") or "").strip()
    if ts:
        from datetime import datetime
        try:
            datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith(("Z", "z")) else ts)
        except ValueError:
            raise ActionError("time must be ISO-8601, e.g. 2026-06-20T14:05") from None
    host = str(a.get("host") or "").strip()
    if host:
        host = _host(g, host)[1]
    ev = {"title": title, "severity": sev, "ts": ts, "host": host,
          "notes": str(a.get("notes") or "").strip()[:1000]}
    return (ev, f"Add Timeline event: {title}",
            [("When", "", ts or "no time"), ("Host", "", host or "-"), ("Severity", "", sev)], {})


def _apply_event(case_id, a):
    return _store().add_manual_timeline_event(case_id, a)


def _revert_event(case_id, a, undo):
    eid = undo.get("event_id")
    if not eid:
        raise ActionError("this event's id was not recorded, delete it on the Timeline")
    return _store().delete_manual_timeline_event(case_id, eid)


# The chat's older verdict offer (llm_sim.detect_disposition: "that PsExec was IT"),
# on a finding OR an entity, now also a card. Typing "confirm" still applies it
# (store.chat_case); whichever comes first closes the other.

def _prep_disposition(case_id, d, g, a):
    target = str(a.get("target") or "").strip()
    if not target or (target not in g.entities and not any(f.id == target for f in g.findings)):
        raise ActionError(f"nothing named '{target}' in this case")
    verdict = str(a.get("verdict") or "benign").strip()
    attribution = str(a.get("attribution") or "it_admin").strip()
    scope = "environment" if a.get("scope") == "environment" else "case"
    label = str(a.get("label") or target)[:200]
    prev = next((x for x in d.get("dispositions") or [] if x.get("target") == target), None)
    effect = ("suppressed from active findings and out of host risk; the case is re-analysed"
              if verdict == "benign" else "counted as attacker activity; the case is re-analysed")
    return ({"target": target, "label": label, "verdict": verdict, "attribution": attribution,
             "reason": str(a.get("reason") or "")[:500], "scope": scope, "offer_user": a.get("offer_user") or ""},
            f"Mark {label} {verdict} ({attribution})",
            [("Verdict", f"{prev['verdict']} ({prev.get('attribution')})" if prev else "none",
              f"{verdict} ({attribution})"), ("Applies to", "", "every case (environment)" if scope == "environment"
                                                  else "this case"), ("Effect", "", effect)],
            {"previous": prev})


def _apply_disposition(case_id, a):
    st = _store()
    if a.get("offer_user"):                     # the typed-"confirm" offer for the same change is spent
        st._take_pending_disposition(case_id, a["offer_user"])
    return st.set_disposition(case_id, a["target"], verdict=a["verdict"], attribution=a["attribution"],
                              reason=a.get("reason") or "", scope=a.get("scope") or "case")


def _revert_disposition(case_id, a, undo):
    st, prev = _store(), (undo or {}).get("previous")
    if prev:
        return st.set_disposition(case_id, a["target"], verdict=prev.get("verdict") or "benign",
                                  attribution=prev.get("attribution") or "it_admin",
                                  reason=prev.get("reason") or "", scope=prev.get("scope") or "case")
    return st.clear_disposition(case_id, a["target"])


def applied_elsewhere(case_id, target, user) -> None:
    """The analyst typed "confirm" for the offer: its card is applied, not left waiting."""
    try:
        st = _store()
        for a in list_actions(st.get_case(case_id) or {}, status=_PENDING):
            if a.get("action") == "set_disposition" and a["args"].get("target") == target \
                    and a.get("for_user") == user:
                _mutate_action(case_id, a["id"], lambda x: {**x, "status": _APPLIED, "decided_by": user,
                                                            "decided_at": st._now_iso(), "applied_by_typing": True})
    except Exception:                                    # noqa: BLE001 -- the verdict is applied either way
        pass


def add_to_turn(act) -> None:
    """A card made outside the tool loop (store.chat_case's offer) joins this answer's cards."""
    t = _TURN.get()
    if t is not None and act["id"] not in {x["id"] for x in t["proposed"]}:
        t["proposed"].append(act)


# --- collecting more: a collection on case hosts, or a hunt over the fleet ----------
# Both run a stored Velociraptor BLUEPRINT through the Collection page's own routes
# (agentic.start_agentic_run, velociraptor.run_bestpractice_hunts), so every check
# those make -- client id and artifact name shapes, row/byte caps, run settings --
# applies to a chat-started one too. The run is attached to the case and watched:
# store.watch_and_fuse re-analyses the case when it lands. Only artifacts that have
# a mapper (mappers.SUPPORTED_ARTIFACTS) reach the case; the preview says how many.
# shortcut: blueprints only -- a one-off artifact or an IOC search needs the raw-rows
# store (P3) or a custom artifact (P5) before its results can reach the case.

# keys.asset_id: asset:endpoint:<client id>. The org is the caller's (velo_org), as on the
# Collection page. shortcut: a case spanning orgs collects in the caller's org only.
_CLIENT_RE = __import__("re").compile(r"C\.[0-9a-fA-F]{16}")


def _blueprint(a):
    from services.storage.blueprint_store import get_velociraptor_blueprint, load_velociraptor_blueprints
    want = str(a.get("blueprint") or "").strip()
    if not want:
        raise ActionError("name the blueprint (the blueprints tool lists them)")
    bp = get_velociraptor_blueprint(want) or next(
        (b for b in load_velociraptor_blueprints() if str(b.get("name") or "").strip().lower() == want.lower()), None)
    if not bp:
        raise ActionError(f"no blueprint '{want}'")
    return bp


def _feeds_case(artifacts) -> int:
    from .mappers import SUPPORTED_ARTIFACTS
    return sum(1 for x in artifacts or [] if str(x).split("/")[0].lower() in SUPPORTED_ARTIFACTS)


def list_blueprints() -> list:
    """The `blueprints` tool: what can be collected, and how much of it reaches the case."""
    from services.storage.blueprint_store import load_velociraptor_blueprints
    return [{"id": b.get("id"), "name": b.get("name"), "artifacts": len(b.get("artifacts") or []),
             "reach_the_case": _feeds_case(b.get("artifacts"))} for b in load_velociraptor_blueprints()]


def _prep_collect(case_id, d, g, a):
    bp = _blueprint(a)
    hosts = a.get("hosts") or []
    hosts = [hosts] if isinstance(hosts, str) else list(hosts)
    if not hosts:
        raise ActionError("name the case hosts to collect from")
    cids, labels = [], []
    for h in hosts[:50]:
        aid, label = _host(g, h)
        e = g.entities.get(aid)
        m = _CLIENT_RE.search(aid) or _CLIENT_RE.search(str((e.attrs if e else {}).get("client_id") or ""))
        if not m:
            raise ActionError(f"{label} has no Velociraptor client in this case: collect from it on the Collection page")
        cids.append(m.group(0))
        labels.append(label)
    minutes = 30 if a.get("minutes") is None else a.get("minutes")
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= 1440:
        raise ActionError("minutes must be a whole number between 1 and 1440")
    arts = bp.get("artifacts") or []
    return ({"blueprint_id": bp["id"], "blueprint": bp.get("name"), "client_ids": sorted(set(cids)),
             "hosts": labels, "minutes": minutes},
            f"Collect {bp.get('name')} from {', '.join(labels[:3])}" + (f" +{len(labels) - 3}" if len(labels) > 3 else ""),
            [("Blueprint", "", f"{bp.get('name')} ({len(arts)} artifacts, {_feeds_case(arts)} reach the case)"),
             ("Hosts", "", ", ".join(labels[:10]) + (" …" if len(labels) > 10 else "")),
             ("Runs for", "", f"up to {minutes} min"),
             ("Results", "", "attached to this case, re-analysed when they land")], {})


def _prep_hunt(case_id, d, g, a):
    labels = a.get("labels") or []
    labels = [labels] if isinstance(labels, str) else [str(x) for x in labels][:20]
    if a.get("artifact"):
        from . import rawdata
        art, params, mapped = rawdata.checked_artifact(a)
        return ({"artifact": art, "parameters": params, "labels": labels},
                f"Hunt {art} across " + (f"clients labelled {', '.join(labels)}" if labels else "the whole fleet"),
                [("Artifact", "", art)]
                + ([(f"Parameter {k}", "", v) for k, v in params.items()] or [("Parameters", "", "the artifact's defaults")])
                + [("Targets", "", f"clients labelled {', '.join(labels)}" if labels else "every Velociraptor client, the case's and others"),
                   ("Results", "", "attached to this case as they arrive, re-analysed when the hunt ends" if mapped else
                    "raw data: read with raw_query when it lands (not added to the case graph)")], {})
    bp = _blueprint(a)
    arts = bp.get("artifacts") or []
    return ({"blueprint_id": bp["id"], "blueprint": bp.get("name"), "labels": labels},
            f"Hunt {bp.get('name')} across " + (f"clients labelled {', '.join(labels)}" if labels else "the whole fleet"),
            [("Blueprint", "", f"{bp.get('name')} ({len(arts)} artifacts, {_feeds_case(arts)} reach the case)"),
             ("Targets", "", f"clients labelled {', '.join(labels)}" if labels else "every Velociraptor client, the case's and others"),
             ("Results", "", "attached to this case as they arrive, re-analysed when the hunt ends")], {})


def _may_call(endpoint, method) -> None:
    """The analyst's role against the wrapped route's own rule (access_policy): the
    before_request gate does not run for a view called in-process. Deciding a card needs
    Operator; a route that needs more -- Admin, a password typed again -- must not be
    reachable through a card by a lower role (review 2026-12-20)."""
    if not endpoint:
        return
    from flask import has_request_context, session
    if not has_request_context():
        return
    from services import access_policy, case_access, users
    row = case_access.caller_row(session)
    if row is None:                                      # the box itself (loopback, no session)
        return
    rule = access_policy.rule_for(endpoint, method)
    if rule.step_up:
        raise ActionError("this needs your password again: do it on its page")
    if users.rank(row.get("role")) < users.rank(rule.role):
        raise ActionError(f"your role cannot do this ({endpoint} needs {rule.role})")


def _call_view(view, body, case_id=None, endpoint=None, method="POST") -> dict:
    """Run a route function with `body`, as the signed-in analyst: its own checks apply.
    `case_id`: the case the card belongs to, as the active case (g.case_id, what the app
    reads off X-Case-Id): the run a collection or hunt starts is tagged to it, not to
    whatever case another tab made active -- attach_runs refuses a run of another case."""
    from flask import current_app, g, session
    _may_call(endpoint, method)
    outer = dict(session)
    with current_app.test_request_context(json=body):
        from flask import session as inner
        inner.update(outer)
        before = getattr(g, "case_id", None)
        if case_id:
            g.case_id = case_id
        try:
            resp = view()
        finally:
            if case_id:
                g.case_id = before
    resp, code = (resp if isinstance(resp, tuple) else (resp, getattr(resp, "status_code", 200)))[:2]
    data = resp.get_json(silent=True) if hasattr(resp, "get_json") else None
    if code >= 400 or not isinstance(data, dict) or data.get("error"):
        raise ActionError(str((data or {}).get("error") or f"the run did not start (HTTP {code})"))
    return data


def _watch(case_id, run_ids):
    """Attach the runs to the case. No watcher of our own: every run type a card starts
    (velociraptor_collection / _hunt / _adopt) is in workflow_service.AGENTIC_TYPES, so its
    terminal status arms autofuse -- ONE debounced re-fuse when the case goes quiet. A
    watch_and_fuse per run re-fused at once, per run, on top of that: ten hosts, ten full
    rebuilds (review 2026-12-20)."""
    st = _store()
    members, rejected = st.attach_runs(case_id, run_ids)
    if rejected:                  # started, but tagged to another case: say so where the analyst looks
        st.log_case_event(case_id, "Action · run not attached", "warning",
                          f"{len(rejected)} run(s) belong to another case: see Workflows")
    return {"run_ids": ",".join(run_ids), "attached": len(members), "rejected": len(rejected)}


def _apply_collect(case_id, a):
    from routes.agentic_routes import start_agentic_run
    res = _call_view(start_agentic_run, {"blueprint_id": a["blueprint_id"], "client_ids": a["client_ids"],
                                         "collection_minutes": a["minutes"]}, case_id=case_id,
                     endpoint="agentic.start_agentic_run")
    return _watch(case_id, [res["run_id"]])


def _apply_hunt(case_id, a):
    from routes.velociraptor_routes import run_bestpractice_hunts
    if a.get("artifact"):
        what = {"blueprint_name": a["artifact"], "artifacts": [a["artifact"]],
                "artifact_params": {a["artifact"]: dict(a.get("parameters") or {})}}
    else:
        bp = _blueprint({"blueprint": a["blueprint_id"]})
        what = {"blueprint_id": a["blueprint_id"], "blueprint_name": bp.get("name"), "artifacts": bp.get("artifacts") or []}
    res = _call_view(run_bestpractice_hunts, {**what,
                                              "include_labels": a.get("labels") or []}, case_id=case_id,
                     endpoint="velociraptor.run_bestpractice_hunts")
    rids = res.get("run_ids") or ([res["run_id"]] if res.get("run_id") and res.get("hunt_id") else [])
    if not rids:
        # the bulk route answers 200 with hunt_id None when Velociraptor refused the hunt
        raise ActionError(str(res.get("message") or "the hunt did not start"))
    return _watch(case_id, rids)


def _revert_run(case_id, a, undo):
    raise ActionError("a collection or hunt cannot be undone: stop it on the Workflows page")


ACTIONS = {
    "set_host_status": (_prep_host, _apply_host, _revert_host),
    "set_verdict": (_prep_verdict, _apply_verdict, _revert_verdict),
    "set_identity_verdict": (_prep_identity, _apply_identity, _revert_identity),
    "add_timeline_event": (_prep_event, _apply_event, _revert_event),
    "set_disposition": (_prep_disposition, _apply_disposition, _revert_disposition),
    "run_collection": (_prep_collect, _apply_collect, _revert_run),
    "run_hunt": (_prep_hunt, _apply_hunt, _revert_run),
}

# For the chat's tool list: what each takes.
SIGNATURES = {
    "set_host_status": '{"host":"<name>","status":"compromised|isolated|reimaged|clean|"}',
    "set_verdict": '{"finding_id":"<id>","status":"true_positive|false_positive|known|pending","notes":"..."}',
    "set_identity_verdict": '{"account":"<DOMAIN\\\\user>","verdict":"compromised|not_compromised|"}',
    "add_timeline_event": '{"title":"...","ts":"<ISO time>","host":"<name>","severity":"informational|low|medium|high|critical","notes":"..."}',
    "run_collection": '{"blueprint":"<id or name>","hosts":["<case host>",...],"minutes":30}',
    "run_hunt": '{"blueprint":"<id or name>","labels":["<client label>",...]}  (no labels = the whole fleet; or, in place of the '
                'blueprint, one existing artifact: "artifact":"<name>","parameters":{"<name>":"<value>"})',
}


# --- the whole list: this module's actions plus each area's own module -----------
# Each area module (actions_case, actions_timeline, actions_identity, rawdata) exports
# ACTIONS / SIGNATURES (same contract as above) and READ_TOOLS {name: (fn(case_id,
# args) -> dict, description)}. Merged lazily: they import this module's helpers.
_AREA_MODULES = ("actions_case", "actions_timeline", "actions_identity", "rawdata", "containment", "data_gaps")
_REG = {}


def registry() -> tuple:
    """(actions, signatures, read_tools) of every area. A module that fails to import
    is left out and logged once, never a broken chat."""
    if not _REG:
        import importlib
        acts, sigs, reads, now = dict(ACTIONS), dict(SIGNATURES), {}, {}
        for name in _AREA_MODULES:
            try:
                m = importlib.import_module(f"{__package__}.{name}")
            except Exception as e:                       # noqa: BLE001
                print(f"[ACTIONS] {name} not loaded: {type(e).__name__}: {e}", flush=True)
                continue
            acts.update(getattr(m, "ACTIONS", {}) or {})
            sigs.update(getattr(m, "SIGNATURES", {}) or {})
            reads.update(getattr(m, "READ_TOOLS", {}) or {})
            now.update(getattr(m, "STATE_NOW", {}) or {})   # {name: fn(d, args) -> undo payload now}
        _REG.update(actions=acts, signatures=sigs, reads=reads, state_now=now)
    return _REG["actions"], _REG["signatures"], _REG["reads"]


def read_tools() -> dict:
    return registry()[2]


def run_read_tool(case_id, name, args) -> dict:
    """A read tool, as the chat and the lead agent call it: never raises."""
    t = read_tools().get(name)
    if not t:
        return {"error": f"unknown tool '{name}'"}
    try:
        out = t[0](case_id, args if isinstance(args, dict) else {})
        return out if isinstance(out, dict) else {"result": out}
    except ActionError as e:
        return {"error": str(e)}
    except Exception as e:                               # noqa: BLE001 -- a lookup, never a crash
        return {"error": f"{type(e).__name__}: {e}"[:300]}


# --- storage ----------------------------------------------------------------------

_LOCK = threading.Lock()


def _new_id(case_id, name):
    # random: ids built from the time (1 s resolution) collided for the proposals of one answer
    import uuid
    return "act:" + uuid.uuid4().hex[:16]


def list_actions(d, *, status=None, thread=None) -> list:
    out = [a for a in (d or {}).get("case_actions") or [] if isinstance(a, dict)]
    if status:
        out = [a for a in out if a.get("status") == status]
    if thread:
        out = [a for a in out if a.get("thread") == thread]
    return out


def get_action(d, action_id):
    return next((a for a in list_actions(d) if a.get("id") == action_id), None)


def _mutate_action(case_id, action_id, fn):
    """fn(action) -> new action or raise; atomic on the case row. Returns the new action."""
    st, out = _store(), {}

    def _m(details):
        acts = [a for a in (details.get("case_actions") or []) if isinstance(a, dict)]
        for i, a in enumerate(acts):
            if a.get("id") == action_id:
                acts[i] = out["a"] = fn(dict(a))
                break
        else:
            raise ActionError("no such action")
        details["case_actions"] = acts
    st._ws().mutate_run_details(case_id, _m)
    return out["a"]


# Reads whose results are PROSE a person or a model wrote (the report, card reasons, file
# descriptions, Log lines, questions): masked strictly (llm_sim._mask_human), like the chat
# question -- the evidence masking finds names in identifier positions only, and a bare name
# in a sentence went out in clear (review 2026-12-20).
PROSE_READS = frozenset({"report", "case_actions", "case_files", "case_log", "autopilot", "org_questions",
                         "report_history", "case_info", "org_reply", "propose"})

# Proposers that are not a person: their card is the same card as anyone's identical one.
_AUTO_ORIGINS = frozenset({"autopilot", "organisation", "suggestion"})


def propose(case_id, name, args, *, user="system", thread=None, why="", origin="chat") -> dict:
    """Validate `args` against the case and store a pending action. Raises ActionError."""
    acts = registry()[0]
    if name not in acts:
        raise ActionError(f"unknown action '{name}' (one of: {', '.join(acts)})")
    st = _store()
    d = st.get_case(case_id)
    if not d:
        raise ActionError("case not found")
    g = st.view_graph(case_id, d, scoped=False)
    stored, title, rows, undo = acts[name][0](case_id, d, g, dict(args or {}))
    act = {"id": _new_id(case_id, name), "action": name, "args": stored, "title": title,
           "preview": [{"label": a, "before": b, "after": c} for a, b, c in rows],
           "why": _plain_why(g, why)[:600], "status": _PENDING, "origin": origin,
           "proposed_by": "model" if origin in ("chat", "follow_up") else user,
           "for_user": user, "thread": str(thread or user), "created_at": st._now_iso(),
           "undo": undo, "undoable": name not in NO_UNDO,
           "kind": "hunt" if name == "run_hunt" else ("collect" if name in COLLECTS else "change")}

    def _m(details):
        acts = [a for a in (details.get("case_actions") or []) if isinstance(a, dict)]
        # the same change still waiting is one card, not two. Two analysts keep their own
        # cards; an automatic proposer (autopilot, the organisation's answers) joins any
        # waiting one -- KESTREL showed "Mark host LT-013 compromised" twice (2026-12-20)
        same = next((a for a in acts if a.get("status") == _PENDING and a.get("action") == name
                     and a.get("args") == stored
                     and (a.get("for_user") == user or origin in _AUTO_ORIGINS
                          or a.get("origin") in _AUTO_ORIGINS)), None)
        if same:
            act.clear()
            act.update(same)
            return
        acts.append(act)
        # Over the cap, rejected/undone cards go first: dropping an applied one loses its Undo.
        while len(acts) > ACTIONS_CAP:
            # Rejected/undone first, then a waiting suggestion (a report card), then any
            # waiting card; an applied one only when nothing else is left -- dropping it
            # loses its Undo (it went first whenever no card had been rejected yet).
            old = next((i for i, x in enumerate(acts) if x.get("status") in (_REJECTED, _UNDONE)), None)
            if old is None:
                old = next((i for i, x in enumerate(acts) if x.get("status") == _PENDING
                            and x.get("origin") == "suggestion" and x is not act), None)
            if old is None:
                old = next((i for i, x in enumerate(acts) if x.get("status") == _PENDING and x is not act), 0)
            gone = acts.pop(old)
            # what the analyst refused autopilot must outlive the card, or the next run
            # applies it again (autopilot._touched; review 2026-12-20)
            if gone.get("origin") == "autopilot" and gone.get("status") in (_REJECTED, _UNDONE):
                ga = gone.get("args") or {}
                bl = details.setdefault("autopilot_blocked", {"findings": [], "hosts": []})
                bl["findings"] = list(dict.fromkeys(bl.get("findings", []) + list(ga.get("finding_ids") or [])))[-5000:]
                bl["hosts"] = list(dict.fromkeys(bl.get("hosts", []) + [h for h in (ga.get("host"),) if h]))[-2000:]
        details["case_actions"] = acts
    st._ws().mutate_run_details(case_id, _m)
    st.log_case_event(case_id, "Action · proposed", "info", f"{act['title']} ({act['origin']}) — awaiting the analyst")
    return act


def _plain_why(g, why) -> str:
    """A card's reason as a person reads it: the detection's name for a finding id and a plain
    time for an ISO stamp ("f_plant0001 ... at 2027-04-07T01:12:00Z" on the lead agent's
    "Mark LT-018 compromised", 2026-12-21)."""
    import re
    from . import it_questions
    text = str(why or "").strip()
    by_id = {f.id: f for f in g.findings}
    text = re.sub(r"[A-Za-z0-9_:.\-]{6,}", lambda m: (f"“{it_questions.detection_name(by_id[m[0]].title)}”"
                                                     if m[0] in by_id else m[0]), text)
    return re.sub(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z?\b", lambda m: it_questions._when(m[0]), text)


def decide(case_id, action_id, decision, *, user="system", verdict=None) -> dict:
    """Apply or reject a pending action, once; or "ask": send a verdict card to the organisation.
    `verdict` (a verdict card) applies the person's own call instead of the proposed one:
    autopilot proposes "attack", the analyst may find it a false positive or expected activity.
    Returns the action (with `result`, and `follow_ups` for a host marked compromised)."""
    if decision not in ("apply", "reject", "ask"):
        raise ActionError("decision must be apply, reject or ask")
    st = _store()
    cur = get_action(st.get_case(case_id) or {}, action_id) or {}
    if decision == "ask" or verdict:
        if cur.get("action") not in ("set_verdict_many", "set_verdict"):
            raise ActionError("only a verdict can be sent to the organisation or changed")
    if decision == "ask":
        def _ask(a):
            if a.get("status") != _PENDING:
                raise ActionError(f"this action is already {a.get('status')}")
            return {**a, "status": _ASKED, "asked_by": user, "asked_at": st._now_iso()}
        with _LOCK:
            a = _mutate_action(case_id, action_id, _ask)
        st.log_case_event(case_id, "Action · sent to the organisation to validate", "info", f"{a['title']} — by {user}")
        return a
    if decision == "apply" and cur.get("action") in ("set_verdict_many", "set_verdict"):
        _decided_verdict(case_id, action_id, cur, verdict or (cur.get("args") or {}).get("status"), user)

    def _claim(a):
        if a.get("status") not in (_PENDING, _ASKED):
            raise ActionError(f"this action is already {a.get('status')}")
        a["status"] = "applying" if decision == "apply" else _REJECTED
        a["decided_by"], a["decided_at"] = user, st._now_iso()
        return a
    with _LOCK:
        a = _mutate_action(case_id, action_id, _claim)
    if decision == "reject":
        st.log_case_event(case_id, "Action · rejected", "info", a["title"])
        return a
    try:
        # What Undo puts back is what is there NOW: a proposal can wait while a colleague
        # changes the same host or finding on the Risk tab or the Timeline.
        undo_now = _state_now(a["action"], st.get_case(case_id) or {}, a["args"])
        res = registry()[0][a["action"]][1](case_id, dict(a["args"]))
    except Exception as e:                                # noqa: BLE001 -- back to pending, say why
        _mutate_action(case_id, action_id, lambda x: {**x, "status": _PENDING, "decided_by": None,
                                                      "decided_at": None, "error": f"{type(e).__name__}: {e}"[:300]})
        raise
    if isinstance(res, dict) and res.get("error"):
        _mutate_action(case_id, action_id, lambda x: {**x, "status": _PENDING, "decided_by": None,
                                                      "decided_at": None, "error": str(res["error"])[:300]})
        raise ActionError(str(res["error"]))
    undo = dict(a.get("undo") or {}, **undo_now)
    if a["action"] == "add_timeline_event" and isinstance(res, dict):
        undo["event_id"] = res.get("finding_id")
    a = _mutate_action(case_id, action_id, lambda x: {**x, "status": _APPLIED, "undo": undo, "error": None,
                                                      "result": _short(res)})
    st.log_case_event(case_id, "Action · applied", "info", f"{a['title']} — by {user}")
    if a["action"] in ("set_verdict_many", "set_verdict"):
        try:                                             # the decided evidence into Evidence
            from . import decision_evidence
            decision_evidence.file(case_id, a, user)
        except Exception as e:                           # noqa: BLE001 -- the verdict stands without it
            st.log_case_event(case_id, "Evidence not filed", "warning", f"{a['title']}: {type(e).__name__}: {e}"[:300])
    if a["action"] == "set_host_status" and a["args"].get("status") in COMPROMISED:
        a = dict(a, follow_ups=follow_up_hosts(case_id, a["args"]["host"]))
    # A person's big change makes the report out of date (autopilot and the
    # organisation's answers suggest it once for their whole batch instead).
    if user != "autopilot" and (a["action"] == "set_host_status" or
                                (a["action"] == "set_verdict_many"
                                 and len(a["args"].get("finding_ids") or []) >= REPORT_CHANGE_ROWS)):
        suggest_report(case_id, f"after: {a['title']}", user=user, thread=a.get("thread"))
    return a


def _decided_verdict(case_id, action_id, cur, verdict, user) -> None:
    """Before a verdict card is applied: the verdict chosen (re-prepared when it differs from the
    proposal, so the preview and Undo match what is applied), and the notes signed by who
    decided -- autopilot's "autopilot: ..." signs the row as autopilot's, and a person who
    applied it would have read "confirmed by autopilot" (2026-12-21)."""
    if verdict not in VERDICTS + ("pending",):
        raise ActionError(f"verdict must be one of: {', '.join(VERDICTS)}")
    st = _store()
    args = dict(cur.get("args") or {}, status=verdict)
    notes = str(args.get("notes") or "")
    if user != "autopilot" and notes.startswith("autopilot:"):
        args["notes"] = ((notes.replace("autopilot:", f"answer from the organisation ({user.split('(', 1)[-1].rstrip(')')}):", 1)
                          if user.startswith("organisation") else
                          notes.replace("autopilot:", f"proposed by autopilot, decided by {user}:", 1)))[:500]
    if args == cur.get("args"):
        return
    d = st.get_case(case_id) or {}
    stored, title, rows, undo = registry()[0][cur["action"]][0](case_id, d, st.view_graph(case_id, d, scoped=False), args)
    _mutate_action(case_id, action_id, lambda x: {
        **x, "args": stored, "title": title, "undo": undo,
        "preview": [{"label": a, "before": b, "after": c} for a, b, c in rows],
        "proposed_status": (cur.get("args") or {}).get("status")} if x.get("status") in (_PENDING, _ASKED) else x)


# A change this big leaves the report describing a different case.
REPORT_CHANGE_ROWS = 10


def suggest_report(case_id, why, *, user="system", thread=None):
    """No card any more: a "Regenerate the report" card after every big change (10+
    verdicts, a host status, a new story, the organisation's answers) popped up more than
    it helped (QA, 2026-12-20). The report is regenerated from the Report tab, or by
    asking in the chat; the callers keep calling this so the rule lives in one place."""
    return None


def _state_now(name, d, args) -> dict:
    """The undo payload for `args` as the case is now ({} for actions without one)."""
    st = _store()
    if name == "set_host_status":
        return {"status": st.host_statuses(d).get(args["host"], "")}
    if name == "set_verdict":
        return {"status": _tl_status(d, args["finding_id"])}
    if name == "set_disposition":
        return {"previous": next((x for x in d.get("dispositions") or [] if x.get("target") == args["target"]), None)}
    if name == "set_identity_verdict":
        prev = st._identity_verdict_for(d.get("identity_verdicts") or [], args["accounts"])
        return {"verdict": (prev or {}).get("verdict", "") if isinstance(prev, dict) else (prev or "")}
    registry()
    fn = _REG.get("state_now", {}).get(name)       # an area module's own (actions_timeline ...)
    return fn(d, args) if fn else {}


def _changed_since(name, d, args):
    """What is there now, when it is no longer what this action set -- else None. Undo
    then refuses: putting back the state before Apply would wipe a colleague's (or a
    later card's) change made since (review 2026-12-20)."""
    if name == "set_host_status":
        now = _store().host_statuses(d).get(args["host"], "")
        return (now or "none") if now != args["status"] else None
    if name == "set_verdict":
        now = _tl_status(d, args["finding_id"])
        return now if now != args["status"] else None
    if name == "set_verdict_many":
        # changed rows are skipped by the undo itself (actions_timeline._revert_many);
        # refuse only when none is left to put back
        moved = [f for f in args.get("finding_ids") or [] if _tl_status(d, f) != args["status"]]
        return f"{len(moved)} of {len(args.get('finding_ids') or [])} re-decided" \
            if moved and len(moved) == len(args.get("finding_ids") or []) else None
    if name == "set_identity_verdict":
        prev = _store()._identity_verdict_for(d.get("identity_verdicts") or [], args["accounts"])
        now = (prev or {}).get("verdict", "") if isinstance(prev, dict) else (prev or "")
        return (now or "none") if now != args["verdict"] else None
    return None


def undo(case_id, action_id, *, user="system") -> dict:
    st = _store()
    cur = get_action(st.get_case(case_id) or {}, action_id)
    if cur and cur.get("status") == _APPLIED:
        now = _changed_since(cur["action"], st.get_case(case_id) or {}, cur["args"])
        if now is not None:
            raise ActionError(f"changed since it was applied (it is {now} now): change it on its tab instead")

    def _claim(a):
        if a.get("status") != _APPLIED:
            raise ActionError(f"only an applied action can be undone (this one is {a.get('status')})")
        a["status"] = "undoing"
        return a
    with _LOCK:
        a = _mutate_action(case_id, action_id, _claim)
    try:
        registry()[0][a["action"]][2](case_id, dict(a["args"]), dict(a.get("undo") or {}))
    except Exception:
        _mutate_action(case_id, action_id, lambda x: {**x, "status": _APPLIED})
        raise
    a = _mutate_action(case_id, action_id, lambda x: {**x, "status": _UNDONE, "undone_by": user,
                                                      "undone_at": st._now_iso()})
    st.log_case_event(case_id, "Action · undone", "info", f"{a['title']} — by {user}")
    return a


def _short(res):
    if not isinstance(res, dict):
        return None
    return {k: v for k, v in res.items() if isinstance(v, (str, int, float, bool)) or v is None}


# --- from the chat ----------------------------------------------------------------

MAX_PROPOSALS_PER_TURN = 3
# This chat turn's analyst, thread and proposals: set by store.chat_case at the start
# of every turn (a Flask worker thread keeps the last value), read by the tool loop.
_TURN = contextvars.ContextVar("case_action_turn", default=None)


# The lead agent covers a whole case in one answer: a likely chain is one card per host
# plus its verdicts, which 3 cut to two cards on a six-host chain (KESTREL, 2026-12-20).
MAX_LEAD_PROPOSALS = 8


def begin_turn(user, thread, cap=None) -> None:
    _TURN.set({"user": user, "thread": thread, "proposed": [], "cap": int(cap or MAX_PROPOSALS_PER_TURN)})


def turn_cap() -> int:
    t = _TURN.get()
    return (t or {}).get("cap") or MAX_PROPOSALS_PER_TURN


def turn_proposals() -> list:
    t = _TURN.get()
    return list(t["proposed"]) if t else []


def propose_from_chat(case_id, args) -> dict:
    """The model's `propose` tool: a pending action, or why not. Its reply says the
    change waits for the analyst, so the answer cannot claim it is done."""
    t = _TURN.get()
    if not t:
        return {"error": "changes can only be proposed in the case chat"}
    cap = t.get("cap") or MAX_PROPOSALS_PER_TURN
    if len(t["proposed"]) >= cap:
        return {"error": f"at most {cap} proposals per answer"}
    a = args if isinstance(args, dict) else {}
    sigs = registry()[1]
    if str(a.get("action") or "") not in sigs:   # set_disposition is the verdict detector's, not the model's
        return {"error": f"unknown action (one of: {', '.join(sigs)})"}
    try:
        act = propose(case_id, str(a.get("action") or ""), a.get("args") if isinstance(a.get("args"), dict) else {},
                      user=t["user"], thread=t["thread"], why=a.get("why") or "", origin="chat")
        if act["id"] not in {x["id"] for x in t["proposed"]}:
            t["proposed"].append(act)
    except ActionError as e:
        return {"error": str(e)}
    except Exception as e:                                 # noqa: BLE001 -- one card, never the answer: a deep search of 7 minutes ended with it
        _store().log_case_event(case_id, "Action · not proposed", "warning", f"{a.get('action')}: {type(e).__name__}: {e}"[:300])
        return {"error": "the change could not be saved. Do not write that it is proposed; go on with the answer"}
    return {"proposed": act["title"], "preview": act["preview"],
            "status": "waiting for the analyst to apply or reject it -- NOT done"}


def chat_prompt() -> str:
    """The chat's instructions for proposing changes (appended to its tool list)."""
    _acts, sigs, reads = registry()
    lines = "\n".join(f"    {n} {sig}" for n, sig in sigs.items())
    looks = "".join(f"\n  {n}({{...}}) -> {desc}" for n, (_fn, desc) in reads.items())
    return ("\n\nCHANGING THE CASE: you cannot change anything yourself. When the analyst states a "
            "fact that should change the case -- a host is compromised or clean, a finding is or is "
            "not the attacker, a person's account is compromised, an event to add to the Timeline -- "
            "PROPOSE it with one JSON object:\n"
            "  {\"tool\":\"propose\",\"args\":{\"action\":\"<name>\",\"args\":{...},"
            "\"why\":\"<the evidence, one line>\"}}\n"
            f"Actions:\n{lines}\n"
            + (f"\nMORE LOOKUPS (same JSON form, read-only):{looks}\n" if looks else "")
            # "START with raw_sources": in a real-model eval (2026-12-20) the model stopped at an
            # empty attached-logs lookup and answered "cannot tell" with the netstat rows unread.
            + ("DATA THE CASE DOES NOT ANALYSE (detections are not always enough): raw_sources lists what "
               "was collected per host, mapped or raw-only; raw_query reads ONE source narrowly -- a host or "
               "two, a time range, a value (an IP, a hash, a name) -- never a whole artifact. START with "
               "raw_sources when the question is about a host's connections, processes, files, logons or "
               "event logs, or the analyst says raw data; an empty logs/search result is NOT 'no data' "
               "until raw_sources was checked; "
               "timesketch_query searches the case's timeline the same way. If the data is not there, "
               "propose collect_artifact: one existing artifact with parameters on the hosts that matter.\n"
               if "raw_query" in reads else "")
            + ("MISSING PIECES: missing_data lists the evidence the case lacks -- what the system can "
               "collect itself (propose those as collect_artifact) and what only the organisation holds "
               "(mail, firewall, proxy, VPN, identity provider, cloud audit...): give the analyst those "
               "request lines to send, exactly as returned. containment_plan says what to contain, in "
               "what order. stories is the attack chains: start there on a large case.\n"
               if "missing_data" in reads else "")
            # One Ask button (2026-12-20): the chat decides when a question needs the lead agent. Each broad
            # question went there: "who is patient zero ?" took 7 minutes with the answer in the report (2026-12-31).
            + ("HOW MUCH WORK -- decide this first:\n"
               "  1. ANSWER AT ONCE, the normal case. what_the_case_already_says has the attack stories and the start of "
               "the case's report. When it or the summary answers the question -- who was first, how they got in, "
               "what happened, which hosts and accounts, how sure it is, what to do next -- answer without a "
               "lookup, in 1 to 6 sentences or a short list, the answer itself first. An open point is a part of the answer: name it in one "
               "line, do not go and look for it.\n"
               "  2. ONE TO THREE LOOKUPS, when a specific fact is not there: one host, account, address, file or time.\n"
               "  3. THE LEAD INVESTIGATOR and its helper agents search the whole case: many minutes. ONLY when the analyst asks "
               "for it (investigate, dig deeper, search all the files, reconstruct the attack) or accepts your "
               "offer of a deep search, or when the question is about the whole case and what_the_case_already_says "
               "has nothing on it. Reply first with only "
               "{\"tool\":\"investigate\",\"args\":{\"question\":\"<the analyst's question>\"}}\n"
               "When a deep search could change your answer, end with one line: what it would look for, and that the "
               "analyst can ask for a deep search.\n")
            + ("THE ORGANISATION'S REPLY: when the analyst pastes an e-mail or message that answers the "
               "questions sent to the organisation, call org_reply({\"text\":\"<the reply>\"}) first -- it "
               "turns each answer into a card -- then say which questions it answered.\n"
               if "org_reply" in reads else "")
            + "To collect more evidence: blueprints({}) lists what can be collected (and how many of its "
            "artifacts reach the case); propose run_collection for case hosts or run_hunt to search the "
            "fleet -- only when the analyst asks, or the question needs data the case does not have, "
            "and say it takes time (the case is re-analysed when the results land).\n"
            "Take finding ids from search / list_findings. Propose only what the analyst said or what "
            f"the evidence plainly shows, at most {MAX_PROPOSALS_PER_TURN} per answer. The analyst applies "
            "or rejects each on a card: in your answer say what you proposed and that it waits for "
            "their approval -- never that it is done.")


# --- after a host is marked compromised -------------------------------------------

def follow_up_hosts(case_id, asset_id) -> list:
    """Hosts someone logged on to FROM this host after its first finding, not marked
    yet: proposed for a check, never marked. One hop, at most FOLLOW_UP_MAX, the most
    recently reached first -- an admin who touches every host would otherwise list them all."""
    try:
        from . import story
        st = _store()
        d = st.get_case(case_id) or {}
        g = st.view_graph(case_id, d, scoped=False)
        first = min((f.ts for f in g.findings if asset_id in (f.asset_ids or []) and f.ts), default=None)
        t0 = story._hour(first)[2] if first else None
        _ran, logons = story._relations(g)
        marked = set(st.host_statuses(d))
        seen = {}
        for hosts in logons.values():
            for dst, evs in hosts.items():
                for t, src in evs:
                    if src == asset_id and dst != asset_id and dst not in marked and (t0 is None or (t and t >= t0)):
                        seen[dst] = max(seen.get(dst) or t, t) if t else seen.get(dst)
        order = sorted(seen, key=lambda h: str(seen[h] or ""), reverse=True)[:FOLLOW_UP_MAX]
        return [{"host": h, "label": (g.entities.get(h).label if g.entities.get(h) else h),
                 "last_logon": str(seen[h]) if seen[h] else None} for h in order]
    except Exception:                                    # noqa: BLE001 -- a suggestion, never a failure
        return []
