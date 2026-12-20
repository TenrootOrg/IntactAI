"""Identity case actions: the Identities tab's buttons, proposed from the chat.

Each one runs the store function the tab's route calls (decide a link or a group,
switch an account off, remove a host, link two entities by hand), so a change made
from the chat is the change the tab makes. Every decision is stored under an id the
store derives from what it names (the link id, "split:<account>",
"hostexcl:<name>:<host>"), so prepare knows it before apply and Undo needs nothing
from apply's result. A decision that replaces an earlier one puts that one back on
Undo, not nothing.

The verdict on a person (compromised / not) is actions.set_identity_verdict.
"""
from __future__ import annotations

from . import actions as _a
from .actions import ActionError

MAX_PEOPLE = 50
MAX_LINKS = 50
_DECISIONS = {"confirm": "confirmed", "confirmed": "confirmed", "decline": "declined", "declined": "declined"}
_KINDS = {"same_identity": "same person", "operates": "operates"}


def _ok(res):
    """Revert's result is not checked by actions.undo: a store error must raise here."""
    if isinstance(res, dict) and res.get("error"):
        raise ActionError(str(res["error"]))
    return res


def _decision(a) -> str:
    d = _DECISIONS.get(str(a.get("decision") or "").strip().lower())
    if not d:
        raise ActionError("decision must be confirm or decline")
    return d


def _people(case_id, d) -> list:
    """The person cards exactly as the Identities tab (GET /identities) shows them."""
    v = _a._store().identity_view(case_id, d)
    if v.get("error"):
        raise ActionError(f"the identities could not be read: {v['error']}")
    return v.get("identities") or []


def _links(people, d) -> dict:
    """link id -> the link, its group (every link between the same two people, which
    the tab confirms or declines together), who it joins and where it stands. Pending
    suggestions, merged groups, and links decided before: a declined link leaves the
    cards but can be confirmed again."""
    out = {}
    for p in people:
        for s in p.get("suggestions") or []:
            for m in s.get("members") or []:
                out.setdefault(m["id"], {**m, "group": s["members"], "people": sorted({p["name"], s["other"]}),
                                         "state": "pending", "score": s.get("score"), "reason": s.get("reason")})
        for x in p.get("merged_from") or []:
            for m in x.get("members") or []:
                out.setdefault(m["id"], {**m, "group": x["members"], "people": x.get("names") or [],
                                         "state": "merged automatically" if x.get("auto") else "merged",
                                         "score": x.get("score"), "reason": x.get("reason")})
    on_cards = {x["id"] for p in people for x in p.get("accounts") or []}
    for r in _a._store()._identity_decisions(d).values():
        if r.get("a_id") and r.get("b_id") and {r["a_id"], r["b_id"]} & on_cards:
            m = {"id": r["id"], "a_id": r["a_id"], "b_id": r["b_id"], "kind": r.get("kind") or "same_identity"}
            out.setdefault(r["id"], {**m, "group": [m], "people": [r["a_id"], r["b_id"]],
                                     "state": r.get("decision"), "score": r.get("confidence"),
                                     "reason": r.get("reason")})
    return out


def _link(case_id, d, a) -> dict:
    lid = str(a.get("link_id") or "").strip()
    if not lid:
        raise ActionError("name the link (its id from the identities tool)")
    link = _links(_people(case_id, d), d).get(lid)
    if not link:
        raise ActionError(f"no identity link '{lid}' in this case (the identities tool lists them)")
    return link


def _restore(case_id, lid, prior):
    """Put back the decision `lid` had before (none: remove it), with the function that made it."""
    st = _a._store()
    if not prior:
        return _ok(st.undo_identity_decision(case_id, lid))
    if prior.get("origin") == "manual":
        return _ok(st.add_manual_identity_link(case_id, prior["a_id"], prior["b_id"],
                                               prior.get("kind") or "same_identity"))
    return _ok(st.decide_identity_link(case_id, lid, prior.get("decision"), a_id=prior.get("a_id"),
                                       b_id=prior.get("b_id"), kind=prior.get("kind"), reason=prior.get("reason")))


def _person(people, name) -> dict:
    """One person card, named by its key, any of its names or one of its accounts."""
    from .identities import _norm_user
    n = str(name or "").strip()
    if not n:
        raise ActionError("name the person")
    want, low = _norm_user(n), n.lower()
    hits = ([p for p in people if p.get("key") == n]
            or [p for p in people if want in {p.get("name"), *(p.get("names") or [])}]
            or [p for p in people if any(low in (x["id"].lower(), str(x.get("label") or "").lower())
                                         for x in p.get("accounts") or [])])
    if len(hits) != 1:
        raise ActionError(f"no person '{n}' in this case" if not hits else
                          f"'{n}' names {len(hits)} people: use the person key "
                          f"({', '.join(str(p.get('key')) for p in hits[:5])})")
    return hits[0]


def _one_account(g, name) -> tuple:
    """(id, label) of ONE account: _accounts also matches every DOMAIN\\user form of a name."""
    ids, typed = _a._accounts(g, name)
    exact = [i for i in ids if i == typed or str(g.entities[i].label or "").lower() == typed.lower()]
    ids = exact if len(exact) == 1 else ids
    if len(ids) != 1:
        raise ActionError(f"'{typed}' names {len(ids)} accounts ({', '.join(ids[:5])}): use the account id")
    return ids[0], g.entities[ids[0]].label or ids[0]


def _entity(g, name) -> tuple:
    """An account or a host by id or name; a name that fits both is never guessed."""
    n = str(name or "").strip()
    if n in g.entities:
        return n, g.entities[n].label or n
    hits, why = [], []
    for find in (_one_account, _a._host):
        try:
            hits.append(find(g, n))
        except ActionError as e:
            why.append(str(e))
    if len(hits) == 1:
        return hits[0]
    raise ActionError(f"'{n}' names an account and a host: use the id" if hits else "; ".join(why))


# --- the actions ------------------------------------------------------------------

def _prep_link(case_id, d, g, a):
    link, decision = _link(case_id, d, a), _decision(a)
    prior = _a._store()._identity_decisions(d).get(link["id"])
    if prior and prior.get("decision") == decision:
        raise ActionError(f"this link is already {decision}")
    who = " ⇄ ".join(link["people"])
    return ({"link_id": link["id"], "a_id": link.get("a_id"), "b_id": link.get("b_id"),
             "kind": link.get("kind") or "same_identity", "reason": link.get("reason") or "",
             "decision": decision, "people": who},
            f"{'Confirm' if decision == 'confirmed' else 'Decline'} identity link {who}",
            [("Identity link", (prior or {}).get("decision") or link["state"], decision),
             ("Effect", "", "one person on the Identities tab" if decision == "confirmed"
              else "kept as separate people")],
            {"prior": prior})


def _apply_link(case_id, a):
    return _a._store().decide_identity_link(case_id, a["link_id"], a["decision"], a_id=a.get("a_id"),
                                            b_id=a.get("b_id"), kind=a.get("kind"), reason=a.get("reason"))


def _revert_link(case_id, a, undo):
    return _restore(case_id, a["link_id"], undo.get("prior"))


def _prep_group(case_id, d, g, a):
    link, decision = _link(case_id, d, a), _decision(a)
    members = [{k: m[k] for k in ("id", "a_id", "b_id", "kind") if m.get(k)} for m in link["group"]]
    decided = _a._store()._identity_decisions(d)
    priors = {m["id"]: decided.get(m["id"]) for m in members}
    if all((p or {}).get("decision") == decision for p in priors.values()):
        raise ActionError(f"every link of this group is already {decision}")
    who = " ⇄ ".join(link["people"])
    return ({"members": members, "decision": decision, "people": who},
            f"{'Merge' if decision == 'confirmed' else 'Separate'} {who}",
            [("Relationship", link["state"], decision), ("Links", "", str(len(members))),
             ("Effect", "", "one person on the Identities tab" if decision == "confirmed"
              else "kept as separate people")],
            {"priors": priors})


def _apply_group(case_id, a):
    return _a._store().decide_identity_group(case_id, a["members"], a["decision"])


def _revert_group(case_id, a, undo):
    priors = undo.get("priors") or {}
    for m in a["members"]:
        _restore(case_id, m["id"], priors.get(m["id"]))
    return {"restored": len(a["members"])}


def _prep_split(case_id, d, g, a):
    aid, label = _one_account(g, a.get("account"))
    p = next((p for p in _people(case_id, d) if any(x["id"] == aid for x in p.get("accounts") or [])), None)
    if p is None:
        raise ActionError(f"{label} is not on any person's card")
    if next(x for x in p["accounts"] if x["id"] == aid).get("disabled"):
        raise ActionError(f"{label} is already switched off on {p['name']}'s card")
    return ({"account_id": aid, "label": label, "person": p["name"]},
            f"Split {label} off {p['name']}",
            [("Account", f"part of {p['name']}", "switched off (not this person)"),
             ("Accounts of the person", str(len(p["accounts"])), str(len(p["accounts"]) - 1))], {})


def _apply_split(case_id, a):
    return _a._store().split_account(case_id, a["account_id"])


def _revert_split(case_id, a, undo):
    return _ok(_a._store().undo_identity_decision(case_id, "split:" + a["account_id"]))   # the tab's "include again"


def _prep_exclude(case_id, d, g, a):
    p = _person(_people(case_id, d), a.get("person"))
    hid, hlabel = _a._host(g, a.get("host"))
    hosts = p.get("hosts") or []
    h = next((h for h in hosts if h["id"] == hid), None)
    if h is None:
        # seen_on comes from the accounts' own activity: evidence, not a name match to undo
        raise ActionError(f"{hlabel} is not among {p['name']}'s operated hosts" +
                          (" (it is where the accounts were seen, which cannot be removed)"
                           if hlabel in (p.get("seen_on") or []) else ""))
    labels = [x["label"] for x in hosts]

    def _show(xs):
        return ", ".join(xs[:6]) + (" …" if len(xs) > 6 else "") or "none"
    return ({"person": p["name"], "name": h["name"], "host_id": hid, "host_label": hlabel},
            f"Remove {hlabel} from {p['name']}'s hosts",
            [("Operated hosts", _show(labels), _show([x for x in labels if x != hlabel]))], {})


def _apply_exclude(case_id, a):
    return _a._store().exclude_host(case_id, a["name"], a["host_id"])


def _revert_exclude(case_id, a, undo):
    return _ok(_a._store().undo_identity_decision(case_id, f"hostexcl:{a['name']}:{a['host_id']}"))


def _prep_manual(case_id, d, g, a):
    from .identities import link_id
    kind = str(a.get("kind") or "same_identity").strip().lower()
    if kind not in _KINDS:
        raise ActionError(f"kind must be one of: {', '.join(_KINDS)}")
    (ai, al), (bi, bl) = _entity(g, a.get("a")), _entity(g, a.get("b"))
    if ai == bi:
        raise ActionError("name two different entities")
    lid = link_id(ai, bi, kind)
    prior = _a._store()._identity_decisions(d).get(lid)
    if prior and prior.get("decision") == "confirmed":
        raise ActionError(f"{al} and {bl} are already linked ({_KINDS[kind]})")
    return ({"a_id": ai, "b_id": bi, "kind": kind, "a": al, "b": bl},
            f"Link {al} ⇄ {bl} ({_KINDS[kind]})",
            [("Link", (prior or {}).get("decision") or "not linked", f"linked: {_KINDS[kind]}"),
             ("Applies", "", "on the Identities tab now; in the graph on the next Refusion")],
            {"id": lid, "prior": prior})


def _apply_manual(case_id, a):
    return _a._store().add_manual_identity_link(case_id, a["a_id"], a["b_id"], a["kind"])


def _revert_manual(case_id, a, undo):
    from .identities import link_id
    return _restore(case_id, undo.get("id") or link_id(a["a_id"], a["b_id"], a["kind"]), undo.get("prior"))


ACTIONS = {
    "decide_identity_link": (_prep_link, _apply_link, _revert_link),
    "decide_identity_group": (_prep_group, _apply_group, _revert_group),
    "split_identity_account": (_prep_split, _apply_split, _revert_split),
    "exclude_identity_host": (_prep_exclude, _apply_exclude, _revert_exclude),
    "link_identities": (_prep_manual, _apply_manual, _revert_manual),
}

def _decisions(d):
    return _a._store()._identity_decisions(d)


# The undo payload as the case is at Apply time (actions._state_now): a colleague's
# decision on the Identities tab while the card waited is what Undo puts back, not the
# one seen at proposal time (review 2026-12-20).
STATE_NOW = {
    "decide_identity_link": lambda d, a: {"prior": _decisions(d).get(a["link_id"])},
    "decide_identity_group": lambda d, a: {"priors": {m["id"]: _decisions(d).get(m["id"]) for m in a["members"]}},
    "link_identities": lambda d, a: _manual_now(d, a),
}


def _manual_now(d, a):
    from .identities import link_id
    lid = link_id(a["a_id"], a["b_id"], a["kind"])
    return {"id": lid, "prior": _decisions(d).get(lid)}

SIGNATURES = {
    "decide_identity_link": '{"link_id":"<id from identities>","decision":"confirm|decline"}',
    "decide_identity_group": '{"link_id":"<any link id of the pair>","decision":"confirm|decline"}  (every link between the two people)',
    "split_identity_account": '{"account":"<DOMAIN\\\\user or account id>"}  (not this person)',
    "exclude_identity_host": '{"person":"<name or key>","host":"<name>"}  (a host wrongly matched to the person by name)',
    "link_identities": '{"a":"<account or host>","b":"<account or host>","kind":"same_identity|operates"}',
}


# --- read tool --------------------------------------------------------------------

def _read_identities(case_id, args) -> dict:
    """The case's people as the Identities tab shows them, compact, with the link ids
    the identity actions take."""
    st = _a._store()
    d = st.get_case(case_id)
    if not d:
        return {"error": "case not found"}
    try:
        people = _people(case_id, d)
    except ActionError as e:
        return {"error": str(e)}
    q = str((args or {}).get("name") or "").strip().lower()
    if q:
        people = [p for p in people if q in " ".join([str(p.get("name") or ""), *(p.get("names") or []),
                                                      *(str(x.get("label") or "") for x in p.get("accounts") or [])]).lower()]
    groups = {}                                         # one row per group: the tab decides them together
    for lk in _links(people, d).values():
        groups.setdefault(lk["group"][0]["id"], lk)
    links = sorted(groups.values(), key=lambda lk: (lk["state"] != "pending", -(lk.get("score") or 0)))
    return {
        "people": [{"key": p.get("key"), "name": p.get("name"),
                    "accounts": [str(x.get("label") or x.get("id") or "") + (" (switched off)" if x.get("disabled") else "")
                                 for x in p.get("accounts") or []][:10],
                    "hosts": [h.get("label") for h in p.get("hosts") or []][:10],
                    "seen_on": (p.get("seen_on") or [])[:10], "verdict": p.get("verdict"),
                    "worst": p.get("worst"), "finding_rows": p.get("finding_rows") or 0}
                   for p in people[:MAX_PEOPLE]],
        "people_total": len(people),
        "links": [{"id": lk["group"][0]["id"], "people": lk["people"], "state": lk["state"],
                   "confidence": lk.get("score"), "reason": lk.get("reason") or "",
                   **({"link_ids": [m["id"] for m in lk["group"]]} if len(lk["group"]) > 1 else {})}
                  for lk in links[:MAX_LINKS]],
        "links_total": len(links),
    }


READ_TOOLS = {
    "identities": (_read_identities, 'the case\'s people (accounts, hosts, verdict) and the identity links to '
                                     'confirm or decline, with their ids; {"name":"<filter>"}'),
}
