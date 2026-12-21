"""What a decision rests on, shown before it is taken and filed once it is (2026-12-21).

"If it finds enough evidence it takes pictures and lets me review it ... then I choose if it is
enough to be false positive or true positive or whatever, unless we need validation from the
customer; it automatically inserts it into the evidence once we validate it. We only do the
interaction with the organisation; the system does everything automatically."

  context(case_id, d, action) -> {rows, more_rows, pictures, against}
      the rows the card would change, in words (detection, time, computer, key fields, where
      the evidence is, what is decided about it), up to PICTURES rendered source records, and
      what speaks against it: the same detection set aside as routine on other computers, a
      step that is only a weak link, rows confirmed by autopilot and not by a person.
  file(case_id, action, user) -> int
      once a verdict card is applied -- by a person, by autopilot, by the organisation's answer
      -- its evidence goes into Evidence, linked to the rows, saying what was decided and by whom.
"""
from __future__ import annotations

import base64

from . import it_questions as itq, render, story

PICTURES = 2          # rendered source records on a card
ROWS = 8              # rows described on a card (the rest are counted)
VERDICT_ACTIONS = ("set_verdict_many", "set_verdict")
WORDS = {"true_positive": "attack (true positive)", "false_positive": "false positive",
         "known": "expected activity", "pending": "open again"}


def _store():
    from . import store
    return store


def _ids(g, a, stories) -> list:
    """The rows a card is about: its own, or for a host card the story steps on that host."""
    args = a.get("args") or {}
    ids = list(args.get("finding_ids") or []) + [x for x in (args.get("finding_id"),) if x]
    if not ids and a.get("action") == "set_host_status" and args.get("host"):
        label = render._host_label(g, args["host"])
        ids = [i for st in (stories or {}).get("stories") or [] for s in st.get("steps") or []
               if label in (s.get("hosts") or []) for i in s.get("finding_ids") or []]
    return list(dict.fromkeys(ids))


def _decided(v) -> str:
    if not v:
        return "not decided"
    return WORDS.get(v.get("status"), v.get("status") or "?") + (f", by {v['by']}" if v.get("by") else "")


def context(case_id, d, a) -> dict:
    st = _store()
    g = st.view_graph(case_id, d)
    stories = st.case_stories(case_id, d, g) or {}
    by_id = {f.id: f for f in g.findings}
    ids = [i for i in _ids(g, a, stories) if i in by_id]
    verdicts = render.analyst_verdicts(d.get("dispositions"), d.get("timeline_validations"), g)
    rows, pictures = [], []
    for fid in ids[:ROWS]:
        f = by_id[fid]
        t = itq.technical(g, f)
        src = (t.get("sources") or [{}])[0]
        rows.append({"id": fid, "detection": itq.detection_name(f.title), "time": t.get("time") or "",
                     "host": t.get("host") or "", "fields": (t.get("fields") or [])[:3],
                     "source": " · ".join(x for x in (src.get("artifact"), ("flow " + src["flow"]) if src.get("flow") else "",
                                                       ("row " + str(src["row"])) if src.get("row") else "") if x),
                     "decided": _decided(verdicts.get(fid))})
        if len(pictures) < PICTURES:
            try:
                from .evidence_image import render_png, source_record
                rec = source_record(f, t, st.get_evidence_rows(case_id, fid, max_rows=3) or [])
                if rec:
                    png = render_png(rec)
                    pictures.append({"src": "data:image/png;base64," + base64.b64encode(png.getvalue()).decode(),
                                     "caption": f"{itq.detection_name(f.title)} · {rec.get('host') or ''} · "
                                                f"{rec.get('artifact')} row {rec.get('row')}"})
            except Exception:                            # noqa: BLE001 -- the card without its picture
                pass
    return {"rows": rows, "more_rows": max(len(ids) - ROWS, 0), "pictures": pictures,
            "against": _against(d, g, stories, ids, by_id, verdicts)}


def _against(d, g, stories, ids, by_id, verdicts) -> list:
    """What speaks against the card, so a person weighs it before applying: on KESTREL both
    detections behind "Mark LT-018 compromised" fire on 54-55 of 70 computers as routine."""
    out = []
    norm = render._title_normaliser(g)
    routine = {r["rule"]: r for r in stories.get("routine_rules") or []}
    status = itq.routine_status(stories, d, g) if routine else {}
    for rule in dict.fromkeys(story.rule_name(norm, by_id[i]) for i in ids):
        r = routine.get(rule)
        if r:
            out.append(f"“{itq.detection_name(rule)}” also fires on {r['hosts']} computer(s), {r['rows']:,} times, and was "
                       f"set aside there as routine ({'; '.join(r.get('why') or [])}). The organisation has "
                       f"{'confirmed' if status.get(rule) == 'confirmed' else 'not confirmed'} that routine.")
    idset = set(ids)
    for sty in stories.get("stories") or []:
        for k, s in enumerate(sty.get("steps") or [], 1):
            if idset & set(s.get("finding_ids") or []) and s.get("belief_word") == "possible":
                out.append(f"Story {sty.get('n')}, step {k} ({s.get('title')}) is only a weak link to the rest of the story.")
    by_auto = sum(1 for i in ids if (verdicts.get(i) or {}).get("by") == "autopilot")
    if by_auto:
        out.append(f"{by_auto} of these rows were marked by autopilot, not by a person.")
    return out[:6]


def file(case_id, a, user) -> int:
    """The evidence of an applied verdict card into Evidence, linked to its rows."""
    if a.get("action") not in VERDICT_ACTIONS:
        return 0
    from . import autopilot
    st = _store()
    d = st.get_case(case_id) or {}
    stories = st.case_stories(case_id, d) or {}
    g = st.view_graph(case_id, d)
    status = (a.get("args") or {}).get("status")
    decision = f"{WORDS.get(status, status)}, by {user}"
    return autopilot._attach_evidence(case_id, d, stories, set(_ids(g, a, stories)), decision=decision, by=user)
