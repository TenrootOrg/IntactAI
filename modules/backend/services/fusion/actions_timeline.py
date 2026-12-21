"""Case actions for the Timeline, the disposition checklist and Scopes (see actions.py).

Same contract as actions.ACTIONS: prepare -> (stored args, title, preview rows, undo
payload), apply -> result, revert -> result or ActionError. Each apply calls the store
function the Timeline / checklist / Scopes button's route calls, so a chat-proposed
change is the change that button makes.

STATE_NOW[name](d, args) is the undo payload as the case is NOW: actions.decide must
take it at apply time (a card can wait while a colleague changes the same rows), as
actions._state_now does for its own actions.

READ_TOOLS are the chat's bounded reads of the same views.
"""
from __future__ import annotations

from . import actions as _a
from . import keys
from . import severity as _sev

ActionError = _a.ActionError
MANY_CAP = 200          # rows per verdict / mark-seen card: a card the analyst can still read
ROWS_CAP = 100          # rows a read tool returns


def _list(a, key) -> list:
    v = a.get(key)
    return [v] if isinstance(v, str) else list(v or []) if isinstance(v, (list, tuple)) else []


def _findings(g, a) -> list:
    """Finding ids the model named, resolved (aliases too), deduped, capped."""
    ids = _list(a, "finding_ids")
    if not ids:
        raise ActionError("name the findings (finding_ids from timeline_query / search)")
    if len(ids) > MANY_CAP:
        raise ActionError(f"at most {MANY_CAP} findings per card")
    return list(dict.fromkeys(_a._finding(g, x).id for x in ids))


def _iso(v, what):
    t = keys.to_utc_dt(v) if v not in (None, "") else None
    if v not in (None, "") and t is None:
        raise ActionError(f"{what} must be ISO-8601, e.g. 2026-06-20T14:05")
    return t


def _guard(fn, *args):
    """The store's not-found / not-allowed errors, said as the action's."""
    try:
        return fn(*args)
    except (KeyError, ValueError) as e:
        raise ActionError(str(e.args[0] if e.args else e)) from None


# --- one verdict on many rows ----------------------------------------------------

def _now_verdicts(d, a):
    return {"before": {f: _a._tl_status(d, f) for f in a["finding_ids"]}}


def _prep_many(case_id, d, g, a):
    st = _a._store()
    status = st._TL_LEGACY.get(a.get("status"), a.get("status"))
    if status not in st._TL_STATES:
        raise ActionError(f"verdict must be one of: {', '.join(st._TL_STATES)}")
    # Rows already at this verdict are left out: re-saving them would move their
    # watermark, and the preview would claim a change that is none.
    before = {f: _a._tl_status(d, f) for f in _findings(g, a)}
    ids = [f for f, s in before.items() if s != status]
    if not ids:
        raise ActionError(f"every one of those findings is already {status}")
    by = {}
    for f in ids:
        by[before[f]] = by.get(before[f], 0) + 1
    effect = ("out of risk and the stories" if status in ("false_positive", "known")
              else "counted in risk and the stories")
    rows = [(f"{n} finding(s)", s, status) for s, n in sorted(by.items())]
    rows.append(("Effect", "", f"{effect}; the case is re-analysed once"))
    return ({"finding_ids": ids, "status": status, "notes": str(a.get("notes") or "")[:500]},
            f"Verdict {status} on {len(ids)} finding(s)", rows, {"before": {f: before[f] for f in ids}})


def _apply_many(case_id, a):
    # Autopilot's verdicts (notes "autopilot: ...") are not a person's review: they leave
    # the NEW badges for the analyst and are signed "autopilot" (review 2026-12-20).
    auto = str(a.get("notes") or "").startswith("autopilot:")
    return _a._store().validate_timeline_many(case_id, a["finding_ids"], a["status"], a.get("notes") or "",
                                             ack=not auto, by="autopilot" if auto else None)


def _revert_many(case_id, a, undo):
    before = (undo or {}).get("before") or {}
    if not before:
        raise ActionError("the earlier verdicts were not recorded: set them on the Timeline")
    # A row someone re-decided after Apply keeps that verdict: Undo puts back only the
    # rows still at what this card set (review 2026-12-20: a later FP went back to pending).
    st = _a._store()
    d = st.get_case(case_id) or {}
    items = [{"finding_id": f, "status": s} for f, s in before.items() if _a._tl_status(d, f) == a["status"]]
    if not items:
        raise ActionError("every one of those rows was re-decided since: change them on the Timeline")
    # The batch: one re-fuse for every previous verdict, not one per group.
    return st.validate_timeline_batch(case_id, items, "undone from the chat's action list")


# --- "Mark seen" -------------------------------------------------------------------

def _prep_seen(case_id, d, g, a):
    ids = _findings(g, a)
    ack = d.get("row_ack") or {}
    done = sum(1 for f in ids if f in ack)
    return ({"finding_ids": ids}, f"Mark {len(ids)} row(s) seen",
            [("Reviewed", f"{done} of {len(ids)}", f"{len(ids)} of {len(ids)}"),
             ("Effect", "", "their NEW / grown badges clear until more activity arrives")], {})


def _apply_seen(case_id, a):
    return _a._store().ack_rows(case_id, a["finding_ids"])


def _revert_seen(case_id, a, undo):
    # store.ack_rows overwrites each row's earlier review mark and nothing removes one.
    raise ActionError("'Mark seen' cannot be undone; new activity on these rows still shows as new")


# --- delete an analyst's manual event ----------------------------------------------

def _manual_event(d, eid):
    return next((e for e in d.get("manual_timeline_events") or [] if e.get("finding_id") == eid), None)


def _prep_delete_event(case_id, d, g, a):
    eid = str(a.get("event_id") or "").strip()
    if not eid.startswith("manual:"):
        raise ActionError("only an analyst's manual event (id manual:...) can be deleted")
    ev = _manual_event(d, eid)
    if not ev:
        raise ActionError(f"no manual event '{eid}' in this case")
    shown = f"{ev.get('title')} @ {ev.get('ts') or 'no time'} on {ev.get('host') or '-'}"
    return ({"event_id": eid, "title": ev.get("title") or ""}, f"Delete Timeline event: {ev.get('title')}",
            [("Event", shown, "deleted")], {"event": ev})


def _apply_delete_event(case_id, a):
    return _a._store().delete_manual_timeline_event(case_id, a["event_id"])


def _revert_delete_event(case_id, a, undo):
    ev = (undo or {}).get("event")
    if not ev:
        raise ActionError("the event was already gone when this was applied")
    st = _a._store()
    # The stored record itself, not add_manual_timeline_event: that mints a new id,
    # and an earlier add_timeline_event card's Undo deletes by the old one.
    st._mutate_list_field(case_id, "manual_timeline_events",
                          lambda evs: evs if any(e.get("finding_id") == ev["finding_id"] for e in evs)
                          else list(evs) + [ev])
    st._report_behind(case_id)
    st.log_case_event(case_id, "Timeline · manual event restored", "info",
                      f"{ev.get('title')} @ {ev.get('ts') or 'no ts'} ({ev['finding_id']})")
    return {"event_id": ev["finding_id"], "restored": True}


# --- the disposition checklist ------------------------------------------------------

def _item(d, item_id):
    item = next((x for x in d.get("disposition_checklist") or [] if x.get("id") == item_id), None)
    if not item:
        raise ActionError(f"no checklist item '{item_id}' in this case (the checklist tool lists them)")
    return item


def _now_item(d, a):
    item = next((x for x in d.get("disposition_checklist") or [] if x.get("id") == a["item_id"]), {})
    return {"status": item.get("status") or "pending",
            "verdict": _a._tl_status(d, item["finding_id"]) if item.get("finding_id") else "pending"}


def _prep_checklist(case_id, d, g, a):
    item_id = str(a.get("item_id") or "").strip()
    decision = str(a.get("decision") or "").strip().lower()
    if decision not in ("accept", "decline"):
        raise ActionError("decision must be accept (the customer confirms it benign) or decline (keep it)")
    item = _item(d, item_id)
    before, after = item.get("status") or "pending", "accepted" if decision == "accept" else "declined"
    if before == after:
        raise ActionError(f"that item is already {after}")
    effect = ("the finding is marked benign (customer) and leaves risk; the case is re-analysed"
              if decision == "accept" else "the finding stays a real finding")
    return ({"item_id": item_id, "decision": decision, "finding_id": item.get("finding_id") or ""},
            f"Checklist: {decision} '{str(item.get('question') or item_id)[:120]}'",
            [("Checklist item", before, after), ("Finding", "", item.get("finding_id") or "-"),
             ("Effect", "", effect)], _now_item(d, {"item_id": item_id}))


def _apply_checklist(case_id, a):
    return _a._store().decide_checklist_item(case_id, a["item_id"], a["decision"])


def _revert_checklist(case_id, a, undo):
    st, u = _a._store(), undo or {}
    prev = u.get("status") or "pending"
    if prev == "accepted":
        return st.decide_checklist_item(case_id, a["item_id"], "accept")
    if a["decision"] == "accept":
        # decline takes the customer's benign mark away; accept had also replaced any
        # Timeline verdict on the finding (store.set_disposition), so that goes back too.
        st.decide_checklist_item(case_id, a["item_id"], "decline")
        if a.get("finding_id") and u.get("verdict") not in (None, "", "pending"):
            st.validate_timeline(case_id, a["finding_id"], u["verdict"], "undone from the chat's action list")
    if prev == "pending":
        def _m(items):
            for x in items:
                if x.get("id") == a["item_id"]:
                    x["status"] = "pending"
            return items
        st._mutate_list_field(case_id, "disposition_checklist", _m)
        st._report_behind(case_id)
    return {"item_id": a["item_id"], "status": prev}


# --- Scopes ---------------------------------------------------------------------------

def _scope_rows(d):
    return _a._store().scopes_for_payload(d)


def _scope_ref(d, ref) -> dict:
    """A saved scope named by id, label or name."""
    r = str(ref or "").strip()
    if not r:
        raise ActionError("name the scope (the scopes tool lists them)")
    rows = _scope_rows(d)
    hit = next((s for s in rows if s["id"] == r), None) or next(
        (s for s in rows if r.lower() in (str(s.get("label") or "").lower(), str(s.get("name") or "").lower())), None)
    if not hit:
        raise ActionError(f"no scope '{r}' in this case")
    return hit


def _shown(s) -> str:
    return (s or {}).get("label", "") + (f" · {s['name']}" if (s or {}).get("name") else "")


def _active(d) -> dict:
    return next((s for s in _scope_rows(d) if s.get("active")), {})


def _now_create(d, a):
    st = _a._store()
    return {"active": st._active_scope_id(d), "existed": any(s["id"] == a["scope"] for s in st._scopes(d))}


def _prep_create(case_id, d, g, a):
    st = _a._store()
    w = a.get("window") if isinstance(a.get("window"), dict) else a
    start, end = str(w.get("start") or "").strip(), str(w.get("end") or "").strip()
    if not start:
        raise ActionError("a scope needs a start time")
    t0, t1 = _iso(start, "start"), _iso(end, "end")
    if t1 and t1 < t0:
        raise ActionError("the scope ends before it starts")
    window = {"start": start, "end": end or None}
    sid = st.scope_id_for_window(window)
    undo = _now_create(d, {"scope": sid})
    if undo["existed"] and undo["active"] == sid:
        raise ActionError("that window is already the selected scope")
    label = str(a.get("label") or "").strip()[:120] or None
    new = label or st._window_label(window)
    return ({"scope": sid, "window": window, "label": label, "name": str(a.get("name") or "").strip()[:120]},
            f"{'Select' if undo['existed'] else 'Create'} scope {new}",
            [("Scope", _shown(_active(d)), new),
             ("Saved scopes", str(len(st._scopes(d))), "unchanged (already saved)" if undo["existed"] else "+1"),
             ("Effect", "", "a view of the case: nothing is re-fused, no evidence copied")], undo)


def _apply_create(case_id, a):
    return {"scope": _guard(_a._store().create_scope, case_id, a.get("label"), a["window"], a.get("name") or None)}


def _revert_create(case_id, a, undo):
    st, u = _a._store(), undo or {}
    try:
        st.switch_scope(case_id, u.get("active") or st.FULL_SCOPE_ID)
    except KeyError:
        if u.get("existed"):
            raise ActionError("the scope selected before is gone: select one on the Scopes menu") from None
    if not u.get("existed"):
        # delete_scope would also forget a report or chat written in it since.
        st.delete_scope(case_id, a["scope"])
    return {"scope": u.get("active"), "deleted": None if u.get("existed") else a["scope"]}


def _now_active(d, a):
    return {"active": _a._store()._active_scope_id(d)}


def _prep_select(case_id, d, g, a):
    s = _scope_ref(d, a.get("scope"))
    if s.get("active"):
        raise ActionError(f"{_shown(s)} is already the selected scope")
    return ({"scope": s["id"], "label": _shown(s)}, f"Select scope {_shown(s)}",
            [("Scope", _shown(_active(d)), _shown(s)),
             ("Effect", "", "a view change: nothing re-fused; the report and chat become this scope's")],
            _now_active(d, a))


def _apply_select(case_id, a):
    return _guard(_a._store().switch_scope, case_id, a["scope"])


def _revert_select(case_id, a, undo):
    return _guard(_a._store().switch_scope, case_id, (undo or {}).get("active") or _a._store().FULL_SCOPE_ID)


def _prep_delete_scope(case_id, d, g, a):
    st = _a._store()
    s = _scope_ref(d, a.get("scope"))
    if s["id"] == st.FULL_SCOPE_ID:
        raise ActionError("the full case cannot be deleted")
    return ({"scope": s["id"], "label": _shown(s)}, f"Delete scope {_shown(s)}",
            [("Scope", _shown(s), "deleted"), ("Its report and chat", "saved" if s.get("has_report") else "none", "gone"),
             ("Evidence, verdicts, identities", "", "untouched")], {})


def _apply_delete_scope(case_id, a):
    return _guard(_a._store().delete_scope, case_id, a["scope"])


def _revert_delete_scope(case_id, a, undo):
    raise ActionError("a deleted scope cannot be restored: create the window again (its report and chat are gone)")


def _now_hidden(d, a):
    return {"hidden": _a._store().active_scope_hidden_hosts(d)}


def _prep_hide(case_id, d, g, a):
    st = _a._store()
    if not isinstance(a.get("hidden"), list):
        raise ActionError("hidden must be a list of hosts ([] shows them all again)")
    # Resolved to the case's hosts: a misspelt name would hide nothing and say nothing.
    hidden = sorted({_a._host(g, h)[1] for h in a["hidden"][:200]}, key=str.lower)
    before = st.active_scope_hidden_hosts(d)
    if sorted(before, key=str.lower) == hidden:
        raise ActionError("those are already the hidden hosts")
    s = _active(d)
    return ({"scope": st._active_scope_id(d), "hidden": hidden},
            f"Hide {len(hidden)} host(s) in scope {_shown(s)}" if hidden else f"Show every host in scope {_shown(s)}",
            [(f"Hidden in {_shown(s)}", ", ".join(before) or "none", ", ".join(hidden) or "none"),
             ("Effect", "", "this scope only; nothing re-fused, other scopes unchanged")], {"hidden": before})


def _check_scope(case_id, a, what):
    """Hidden hosts belong to the SELECTED scope: if another one is selected now, the
    change would land there, not where the card said."""
    st = _a._store()
    if st._active_scope_id(st.get_case(case_id) or {}) != a["scope"]:
        raise ActionError(f"another scope is selected now: select the card's scope again to {what}")


def _apply_hide(case_id, a):
    _check_scope(case_id, a, "apply it")
    return _guard(_a._store().set_scope_hidden_hosts, case_id, a["hidden"])


def _revert_hide(case_id, a, undo):
    _check_scope(case_id, a, "undo it")
    return _guard(_a._store().set_scope_hidden_hosts, case_id, (undo or {}).get("hidden") or [])


ACTIONS = {
    "set_verdict_many": (_prep_many, _apply_many, _revert_many),
    "mark_seen": (_prep_seen, _apply_seen, _revert_seen),
    "delete_timeline_event": (_prep_delete_event, _apply_delete_event, _revert_delete_event),
    "checklist_decide": (_prep_checklist, _apply_checklist, _revert_checklist),
    "create_scope": (_prep_create, _apply_create, _revert_create),
    "select_scope": (_prep_select, _apply_select, _revert_select),
    "delete_scope": (_prep_delete_scope, _apply_delete_scope, _revert_delete_scope),
    "set_scope_hidden_hosts": (_prep_hide, _apply_hide, _revert_hide),
}

STATE_NOW = {
    "set_verdict_many": _now_verdicts,
    "delete_timeline_event": lambda d, a: {"event": _manual_event(d, a["event_id"])},
    "checklist_decide": _now_item,
    "create_scope": _now_create,
    "select_scope": _now_active,
    "set_scope_hidden_hosts": _now_hidden,
}

SIGNATURES = {
    "set_verdict_many": '{"finding_ids":["<id>",...],"status":"true_positive|false_positive|known|pending","notes":"..."}  (max 200)',
    "mark_seen": '{"finding_ids":["<id>",...]}  (clears NEW badges; cannot be undone)',
    "delete_timeline_event": '{"event_id":"manual:<id>"}  (analyst-added events only)',
    "checklist_decide": '{"item_id":"<chk_ id>","decision":"accept|decline"}',
    "create_scope": '{"start":"<ISO time>","end":"<ISO time>","label":"...","name":"..."}  (creates and selects it)',
    "select_scope": '{"scope":"<scope id or label>"}',
    "delete_scope": '{"scope":"<scope id or label>"}  (its report and chat go; cannot be undone)',
    "set_scope_hidden_hosts": '{"hidden":["<host>",...]}  (the selected scope only; [] shows all)',
}


# --- reads -------------------------------------------------------------------------

def _cap(args, cap=ROWS_CAP) -> int:
    n = (args or {}).get("limit")
    return max(1, min(n, cap)) if isinstance(n, int) and not isinstance(n, bool) else cap


def timeline_query(case_id, args) -> dict:
    """The case Timeline (store.get_timeline, what GET /timeline serves), filtered."""
    st, a = _a._store(), args if isinstance(args, dict) else {}
    if not st.get_case(case_id):
        return {"error": "case not found"}
    try:
        t0, t1 = _iso(a.get("start"), "start"), _iso(a.get("end"), "end")
    except ActionError as e:
        return {"error": str(e)}
    floor = str(a.get("severity") or "").strip().lower()
    if floor and floor not in _a._SEVERITIES:
        return {"error": "severity must be one of: " + ", ".join(_a._SEVERITIES)}
    status = st._TL_LEGACY.get(a.get("status"), a.get("status")) or ""
    if status and status not in st._TL_STATES:
        return {"error": "status must be one of: " + ", ".join(st._TL_STATES)}
    host = keys.norm_host(a.get("host")) if str(a.get("host") or "").strip() else ""
    text = str(a.get("text") or "").strip().lower()
    out = []
    for r in st.get_timeline(case_id):
        if host and keys.norm_host(r.get("host")) != host:
            continue
        if t0 or t1:
            t = keys.to_utc_dt(r.get("ts"))
            if t is None or (t0 and t < t0) or (t1 and t > t1):
                continue
        if floor and not _sev.at_least(r.get("severity") or "informational", floor):
            continue
        if status and (r.get("validation") or "pending") != status:
            continue
        if text and text not in " ".join(str(r.get(k) or "") for k in ("title", "host", "phase")).lower():
            continue
        out.append(r)
    n = _cap(a)
    return {"matched": len(out), "truncated": len(out) > n,
            "rows": [{"finding_id": r.get("finding_id"), "ts": r.get("ts"), "host": r.get("host"),
                      "title": str(r.get("title") or "")[:200], "severity": r.get("severity"),
                      "status": r.get("validation") or "pending"} for r in out[:n]]}


def checklist(case_id, args) -> dict:
    """The disposition checklist (what GET /checklist serves), optionally one status."""
    d, a = _a._store().get_case(case_id), args if isinstance(args, dict) else {}
    if not d:
        return {"error": "case not found"}
    want = str(a.get("status") or "").strip().lower()
    items = [x for x in d.get("disposition_checklist") or [] if not want or (x.get("status") or "pending") == want]
    n = _cap(a)
    return {"total": len(items), "truncated": len(items) > n,
            "items": [{"id": x.get("id"), "finding_id": x.get("finding_id"),
                       "question": str(x.get("question") or "")[:200], "status": x.get("status") or "pending"}
                      for x in items[:n]]}


def scopes(case_id, args) -> dict:
    """The saved scopes (the dropdown's list) and which one is selected."""
    d = _a._store().get_case(case_id)
    if not d:
        return {"error": "case not found"}
    rows = [{k: s.get(k) for k in ("id", "label", "name", "window", "has_report", "hidden_hosts", "active")}
            for s in _scope_rows(d)]
    return {"active": next((s["id"] for s in rows if s["active"]), None), "scopes": rows}


def count(case_id, args) -> dict:
    """How often something happens, where, by whom, since when: detection rows grouped by rule,
    host, account, day or hour, each with its count and first/last time. The comparison the
    story engine's routine set-aside cannot make for one host: on the blend-in scenario the
    lead agent could not ask "is this rule new on WS-023 / does it-admin ever run it?", and the
    model that could (with this tool) found the intruder the engine set aside (2026-12-21).
    A rule the engine set aside as routine is marked, so the routine can be checked, not taken."""
    from . import render, story
    st, a = _a._store(), args if isinstance(args, dict) else {}
    d = st.get_case(case_id)
    if not d:
        return {"error": "case not found"}
    g = st.view_graph(case_id, d)
    norm = render._title_normaliser(g)
    by = [b for b in (a.get("group_by") if isinstance(a.get("group_by"), list) else [a.get("group_by") or "rule"])
          if b in ("rule", "host", "account", "day", "hour")][:3] or ["rule"]
    w = a.get("where") if isinstance(a.get("where"), dict) else {}
    rq = str(w.get("rule") or "").strip().lower()
    # The account as the model writes it: "CORP\\u0575" arrives with its "\\u0575" read as a JSON
    # escape (one letter), and with the domain the stored names drop -- the lead got "could not be
    # queried" for the one account that told an insider from a nightly job (KESTREL, 2026-12-21).
    import re as _re
    aq_raw = str(w.get("account") or "").strip()
    aq = {v.split("\\")[-1].split("@")[0].lower() for v in
          (aq_raw, _re.sub(r"[^\x00-\x7f]", lambda m: "\\u%04x" % ord(m[0]), aq_raw)) if v} - {""}
    hq = keys.norm_host(w.get("host")) if str(w.get("host") or "").strip() else ""
    try:
        t0, t1 = _iso(w.get("start"), "start"), _iso(w.get("end"), "end")
    except ActionError as e:
        return {"error": str(e)}

    def acct(e):
        return e.split(":", 1)[-1].split("\\")[-1].lower()
    groups, total = {}, 0
    for f in g.findings:
        rule = story.rule_name(norm, f)
        hosts = [render._host_label(g, x) for x in f.asset_ids or []] or ["(no host)"]
        accts = [acct(e) for e in f.entity_ids or [] if e.startswith(("account:", "user:"))] or ["(no account)"]
        if (rq and rq not in rule.lower()) or (hq and not any(keys.norm_host(h) == hq for h in hosts)) \
                or (aq and not any(q in x for q in aq for x in accts)):
            continue
        if t0 or t1:
            t = keys.to_utc_dt(f.ts)
            if t is None or (t0 and t < t0) or (t1 and t > t1):
                continue
        total += 1
        ts = f.ts or ""
        for h in hosts:
            for ac in accts:
                vals = {"rule": rule, "host": h, "account": ac, "day": ts[:10], "hour": ts[11:13]}
                k = tuple(vals[b] for b in by)
                x = groups.setdefault(k, {"rows": 0, "first": ts, "last": ts})
                x["rows"] += 1
                x["first"], x["last"] = min(x["first"] or ts, ts), max(x["last"], ts)
    rarest = a.get("order") == "rarest"
    ordered = sorted(groups.items(), key=lambda kv: (kv[1]["rows"] if rarest else -kv[1]["rows"], kv[0]))
    out = {"total_rows": total, "groups": len(groups), "group_by": by,
           "rows": [dict(zip(by, k), **v) for k, v in ordered[:_cap(a, 100)]]}
    if "rule" in by:
        try:
            routine = {r["rule"] for r in (st.case_stories(case_id, d, g) or {}).get("routine_rules") or []}
            for r in out["rows"]:
                r["set_aside_as_routine"] = r["rule"] in routine
        except Exception:                                # noqa: BLE001 -- the counts without the mark
            pass
    return out


READ_TOOLS = {
    "count": (count, '{"group_by":["rule"|"host"|"account"|"day"|"hour",...],"where":{"rule":"words","host":"name",'
                     '"account":"name","start":"ISO","end":"ISO"},"order":"most|rarest","limit":N} -> detection rows '
                     'counted per group with first and last time: how often, where, by whom, since when. Use it to '
                     'compare one host or account with the rest of the fleet -- is this rule new on this host? does '
                     'this account ever run it? -- before calling anything routine'),
    "timeline_query": (timeline_query, '{"host","start","end","severity","status","text","limit"} -> Timeline rows '
                                       '(max 100); "text" matches the row title, host and phase only -- for words in '
                                       'command lines or paths use search or pivot'),
    "checklist": (checklist, '{"status":"pending|accepted|declined"} -> disposition checklist items (max 100)'),
    "scopes": (scopes, '{} -> saved scopes and the selected one'),
}
