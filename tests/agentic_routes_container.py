"""The agentic Case Analysis routes with REAL Flask, the real store and a fresh SQLite
DB, inside a throwaway container from the backend image (its empty /app/data, no
network): case actions (propose -> decide -> undo, through the routes and through the
in-process route calls), the read tools, the chat route's cards, and the deep
investigation routes. Only the case graph is seeded in memory and the model scripted.
Run through tests/test_agentic_routes_container.py, or by hand:
  docker run --rm --network none -v <repo>/modules/backend:/src:ro -v <repo>/tests:/t:ro \
    -w /src -e PYTHONPATH=/src --entrypoint python3 intact-backend:<tag> /t/agentic_routes_container.py"""
import json
import sys
import time
import traceback
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, "/src")
from flask import Flask  # noqa: E402

from routes.case_routes import case_bp  # noqa: E402
from services.fusion import actions, agents, llm_sim, schema, store  # noqa: E402

FAIL = []


def check(label, ok, detail=""):
    print(("  PASS  " if ok else "  FAIL  ") + label + ("" if ok else f"   <- {detail}"))
    if not ok:
        FAIL.append(label)


app = Flask(__name__)
app.secret_key = "t"
app.register_blueprint(case_bp)
c = app.test_client()
from services import users
users.ensure_table()
uid = users.create("dana", "unused", users.ADMIN, "test", False)
with c.session_transaction() as sess:
    sess["uid"] = uid
    sess["user"] = "dana"

# --- a case and its graph ------------------------------------------------------
r = c.post("/api/cases", json={"name": "route test"})
check("create a case", r.status_code in (200, 201), r.get_data(as_text=True)[:200])
cid = (r.get_json() or {}).get("case_id") or (r.get_json() or {}).get("id")
WS, FS = "asset:endpoint:C.aaaaaaaaaaaaaaaa", "asset:endpoint:C.bbbbbbbbbbbbbbbb"
T0 = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)
g = schema.FusionGraph(case_id=cid)
for aid, label in ((WS, "WS-12"), (FS, "FS-02")):
    g.upsert(schema.Entity(id=aid, type="asset", label=label))
for i, (aid, sev) in enumerate(((WS, "medium"), (FS, "high"))):
    g.findings.append(schema.Finding(id=f"f{i}", title=f"Rule {i}", severity=sev, confidence="medium", summary="s",
                                     ts=(T0 + timedelta(hours=i)).isoformat(), mitre=[], entity_ids=[],
                                     asset_ids=[aid], kind="single"))
store.load_graph = lambda case_id, **k: g if case_id == cid else schema.FusionGraph(case_id=case_id)


def risk_of(host):
    rows = (c.get(f"/api/cases/{cid}/risk").get_json() or {}).get("rows") or []
    return next((x for x in rows if x["host"] == host), {})


def propose(name, args):
    with app.test_request_context():
        return actions.propose(cid, name, args, user="system", origin="chat")


def decide(aid, decision="apply"):
    return c.post(f"/api/cases/{cid}/actions/{aid}/decide", json={"decision": decision})


try:
    # --- host status card: preview, apply through the route, risk, undo --------
    base = risk_of("WS-12")
    a = propose("set_host_status", {"host": "ws-12", "status": "compromised"})
    lst = c.get(f"/api/cases/{cid}/actions?status=pending").get_json()
    check("GET actions lists the pending card", any(x["id"] == a["id"] for x in lst["actions"]), lst)
    r = decide(a["id"])
    check("decide apply -> 200 applied", r.status_code == 200 and r.get_json()["action"]["status"] == "applied",
          r.get_data(as_text=True)[:300])
    after = risk_of("WS-12")
    check("Risk route: compromised host is critical", after.get("severity") == "critical" and
          after.get("reasons", [""])[0] == "Analyst: marked compromised", (base, after))
    check("decide again -> 409", decide(a["id"]).status_code == 409)
    r = c.post(f"/api/cases/{cid}/actions/{a['id']}/undo")
    check("undo -> 200 undone", r.status_code == 200 and r.get_json()["action"]["status"] == "undone",
          r.get_data(as_text=True)[:300])
    check("Risk back after undo", risk_of("WS-12").get("severity") == base.get("severity"), risk_of("WS-12"))
    check("unknown action id -> 404", decide("act:nope").status_code == 404)
    check("bad decision -> 409", decide(propose("set_host_status", {"host": "FS-02", "status": "isolated"})["id"],
                                        "maybe").status_code == 409)

    # --- area actions that run a ROUTE through _call_view (real Flask context) ---
    a = propose("update_case", {"name": "route test renamed", "case_description": "from the chat"})
    r = decide(a["id"])
    det = store.get_case(cid)
    check("update_case via _call_view renames the case", r.status_code == 200 and det.get("name") == "route test renamed",
          (r.get_data(as_text=True)[:300], det.get("name")))
    r = c.post(f"/api/cases/{cid}/actions/{a['id']}/undo")
    check("update_case undo restores the name", store.get_case(cid).get("name") == "route test",
          (r.get_data(as_text=True)[:300], store.get_case(cid).get("name")))

    a = propose("set_analysis_config", {"min_severity": "high"})
    r = decide(a["id"])
    check("set_analysis_config via the config route", r.status_code == 200 and
          store.get_case(cid).get("min_severity") == "high", (r.get_data(as_text=True)[:300], store.get_case(cid).get("min_severity")))
    r = c.post(f"/api/cases/{cid}/actions/{a['id']}/undo")
    check("set_analysis_config undo", r.status_code == 200 and store.get_case(cid).get("min_severity") != "high",
          (r.get_data(as_text=True)[:200], store.get_case(cid).get("min_severity")))

    a = propose("set_branding", {"customer_name": "ACME", "tlp": "GREEN"})
    check("set_branding applies", decide(a["id"]).status_code == 200)

    a = propose("create_scope", {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z", "label": "day one"})
    r = decide(a["id"])
    check("create_scope applies", r.status_code == 200, r.get_data(as_text=True)[:300])
    check("scopes read tool sees it", any("day one" in json.dumps(s) for s in
                                           (actions.run_read_tool(cid, "scopes", {}).get("scopes") or [])),
          actions.run_read_tool(cid, "scopes", {}))
    check("create_scope undo", c.post(f"/api/cases/{cid}/actions/{a['id']}/undo").status_code == 200)

    a = propose("add_timeline_event", {"title": "User saw a ransom note", "ts": "2026-01-01T12:00:00Z", "host": "WS-12"})
    check("add_timeline_event applies", decide(a["id"]).status_code == 200)
    tl = actions.run_read_tool(cid, "timeline_query", {"text": "ransom"})
    check("timeline_query finds the event", tl.get("rows") and "ransom" in tl["rows"][0]["title"].lower(), tl)
    check("add_timeline_event undo", c.post(f"/api/cases/{cid}/actions/{a['id']}/undo").status_code == 200)

    for name in ("case_info", "report_history", "ai_cost", "case_log", "checklist", "identities", "raw_sources"):
        out = actions.run_read_tool(cid, name, {})
        check(f"read tool {name} answers", isinstance(out, dict) and (name == "raw_sources" or "error" not in out), out)

    # --- the chat route returns the turn's cards and stores their ids ---------
    def fake_chat(graph, question, **kw):
        actions.propose_from_chat(cid, {"action": "set_host_status", "args": {"host": "FS-02", "status": "compromised"},
                                        "why": "test"})
        return "Proposed: FS-02 compromised. It waits for your approval."
    with mock.patch.object(llm_sim, "chat", fake_chat), \
            mock.patch.object(store, "_configured_fusion_model", return_value=("m", "claude", {})):
        r = c.post(f"/api/cases/{cid}/chat", json={"question": "FS-02 is compromised"})
    body = r.get_json() or {}
    check("chat route answers with the cards", r.status_code == 200 and len(body.get("actions") or []) == 1,
          r.get_data(as_text=True)[:300])
    hist = c.get(f"/api/cases/{cid}/chat").get_json()
    msgs = hist["threads"][0]["messages"]
    check("chat history keeps the card ids", msgs[-1].get("actions") == [a2["id"] for a2 in body.get("actions") or []],
          msgs[-1])

    # --- the deep investigation routes: 202, progress, answer + cards in the chat
    def fake_deep(case_id, question, *, user="system", thread=None, run_id=None, **kw):
        actions.begin_turn(user, thread)
        actions.propose_from_chat(case_id, {"action": "set_host_status", "args": {"host": "WS-12", "status": "isolated"}})
        agents._progress(case_id, run_id, lambda rec: rec.update(status="done", answer="deep answer"))
        return {"answer": "Deep answer: WS-12 should be isolated (waits for you).", "proposals": actions.turn_proposals()}
    with mock.patch.object(agents, "deep_investigate", fake_deep):
        r = c.post(f"/api/cases/{cid}/deep", json={"question": "what happened on WS-12?"})
        check("deep -> 202 + run id", r.status_code == 202 and r.get_json().get("run_id"), r.get_data(as_text=True)[:200])
        rid = r.get_json().get("run_id")
        for _ in range(40):
            p = c.get(f"/api/cases/{cid}/deep/{rid}").get_json()
            if p.get("status") == "done":
                break
            time.sleep(0.1)
    check("deep progress reaches done", p.get("status") == "done", p)
    time.sleep(0.3)
    msgs = c.get(f"/api/cases/{cid}/chat").get_json()["threads"][0]["messages"]
    check("deep answer and its card land in the chat", "Deep answer" in msgs[-1]["content"] and len(msgs[-1].get("actions") or []) == 1,
          msgs[-1])
    check("deep without a question -> 400", c.post(f"/api/cases/{cid}/deep", json={}).status_code == 400)
    # --- more cards through the real routes ----------------------------------------
    a = propose("set_verdict", {"finding_id": "f1", "status": "false_positive"})
    r = decide(a["id"])
    check("set_verdict applies (real validate_timeline)", r.status_code == 200, r.get_data(as_text=True)[:300])
    vals = {v["finding_id"]: v["status"] for v in store.get_case(cid).get("timeline_validations") or []}
    check("the Timeline verdict is stored", vals.get("f1") == "false_positive", vals)
    check("set_verdict undo", c.post(f"/api/cases/{cid}/actions/{a['id']}/undo").status_code == 200)

    a = propose("set_verdict_many", {"finding_ids": ["f0", "f1"], "status": "known"})
    check("set_verdict_many applies", decide(a["id"]).status_code == 200)

    a = propose("run_collection", {"blueprint": "agentic_quick_wins", "hosts": ["WS-12"], "minutes": 5})
    r = decide(a["id"])
    back = actions.get_action(store.get_case(cid), a["id"])
    # The Collection route answers "started" at once and the run fails later on its own (as the
    # Collection page button does): the card is applied and the run is attached to the case.
    rid = ((back.get("result") or {}).get("run_ids") or "")
    check("a collection starts through the Collection route and its run is attached",
          r.status_code == 200 and back["status"] == "applied" and rid and rid in (store._members_for_case(cid, store.get_case(cid)) or []),
          (r.status_code, back.get("status"), back.get("result")))

    a = propose("refusion", {})
    r = decide(a["id"])
    check("refusion starts (Refusion button route)", r.status_code == 200, r.get_data(as_text=True)[:300])
    check("refusion is not undoable", a.get("undoable") is False)

    ids = actions.run_read_tool(cid, "identities", {"name": "x"})
    check("identities read tool with a filter", "error" not in ids, ids)
    # --- the round-3 routes: files, intake, questions, containment, gaps, autopilot ------
    import io
    r = c.post(f"/api/cases/{cid}/chat/files", data={"note": "from IT", "files": [
        (io.BytesIO(b"date,srcip,dstip,dstport,action\n2026-01-01 10:00,10.0.0.5,198.51.100.9,443,accept\n"), "fw.csv"),
        (io.BytesIO(b"The user on WS-12 saw a ransom note at 09:00 and called the helpdesk."), "notes.txt"),
        (io.BytesIO(b"\x89PNG\r\n\x1a\nxxxx"), "WS-12-screenshot.png")]}, content_type="multipart/form-data")
    body = r.get_json() or {}
    kinds = sorted((f["name"], f["kind"], f["status"]) for f in body.get("files") or [])
    check("chat file drop routes each file (log / notes / file)",
          r.status_code == 200 and {k[0]: k[1] for k in kinds} == {"fw.csv": "log", "notes.txt": "notes", "WS-12-screenshot.png": "file"}, (r.status_code, kinds, body.get("summary")))
    msgs = c.get(f"/api/cases/{cid}/chat").get_json()["threads"][0]["messages"]
    check("the drop is kept in the chat", any("fw.csv" in (m.get("content") or "") for m in msgs), msgs[-2:])
    check("no files -> 400", c.post(f"/api/cases/{cid}/chat/files", data={}, content_type="multipart/form-data").status_code == 400)

    iv = c.get(f"/api/cases/{cid}/intake").get_json()
    check("intake interview has questions", iv.get("questions") and iv.get("mode"), iv)
    he = c.get(f"/api/cases/{cid}/intake?lang=he").get_json()
    check("intake in Hebrew", he.get("language") == "he" and any("\u05d0" <= ch <= "\u05ea" for ch in he.get("intro", "")), he.get("intro"))
    r = c.post(f"/api/cases/{cid}/intake", json={"answers": {iv["questions"][0]["id"]: "A ransom note on WS-12 at 09:00"}})
    check("intake answers saved", r.status_code == 200 and not (r.get_json() or {}).get("error"), r.get_data(as_text=True)[:300])
    check("intake no longer pending", c.get(f"/api/cases/{cid}/intake").get_json().get("pending") is False)
    check("empty answers -> 400", c.post(f"/api/cases/{cid}/intake", json={"answers": {}}).status_code == 400)

    # the rows above all have verdicts by now: one open high row gives the page a question
    g.findings.append(schema.Finding(id="fq", title="Remote access tool run", severity="high", confidence="medium",
                                     summary="s", ts=T0.isoformat(), mitre=[], entity_ids=[], asset_ids=[FS],
                                     kind="single"))
    oq = c.get(f"/api/cases/{cid}/org_questions").get_json()
    check("questions for the organisation answer", isinstance(oq.get("questions"), list), oq)
    def questionnaire(case, lang):
        answer = json.dumps([dict(question="Who approved the work?", why="Determine ownership",
                                  who="IT", refs=[1])])
        def scripted(system, raw, **kw):
            return answer
        with mock.patch.object(llm_sim, "_llm_available", return_value=True), mock.patch.object(
                llm_sim, "_real_llm", side_effect=scripted):
            url = f"/api/cases/{case}/timeline/questions"
            start = c.post(url + f"?lang={lang}&background=1")
            if start.status_code == 200:                   # the finished one, of an unchanged case
                return start
            check("questionnaire starts without holding the connection", start.status_code == 202)
            job = start.get_json()["job"]
            for _ in range(100):
                result = c.get(url + "?job=" + job)
                if result.status_code != 202:
                    return result
                time.sleep(0.05)
            raise AssertionError("questionnaire stuck")

    for lang in ("en", "he"):
        r = questionnaire(cid, lang)
        page = r.get_data(as_text=True)
        check(f"questionnaire page ({lang})", r.status_code == 200 and ("dir=\"rtl\"" in page) == (lang == "he"),
              (r.status_code, page[:200]))
        url = f"/api/cases/{cid}/timeline/questions?lang={lang}&background=1"
        with mock.patch.object(llm_sim, "_llm_available", return_value=True), mock.patch.object(
                llm_sim, "_real_llm", side_effect=AssertionError("no second review of an unchanged case")):
            store.log_case_event(cid, "Looked at", "info")
            # a restart, or a card that only waits, is no change either
            sys.modules["routes.case_routes"]._QUESTION_JOBS.clear()
            store._merge_case_details(cid, {"case_actions": (store.get_case(cid).get("case_actions") or []) + [{"id": "act:w", "status": "pending", "action": "set_host_status", "title": "t", "why": "w", "args": {}, "created_at": "2026-01-01T00:00:00"}]})
            again = c.post(url)
        check(f"opened again: the finished questionnaire ({lang})", again.status_code == 200 and again.get_data(as_text=True) == page, again.status_code)
    store._merge_case_details(cid, {"case_note_for_test": "new"})
    with mock.patch.object(llm_sim, "_llm_available", return_value=True), mock.patch.object(
            llm_sim, "_real_llm", side_effect=AssertionError("the instant page asks no model")):
        quick = c.post(url + "&quick=1")
        check("the instant page, with a model", quick.status_code == 200 and quick.get_data(as_text=True) != page, quick.status_code)
        check("the instant page is one round", c.post(url + "&quick=1").get_data(as_text=True) == quick.get_data(as_text=True))
    checked = questionnaire(cid, "en").get_data(as_text=True)
    check("a changed case gets a new questionnaire", checked != page)
    with mock.patch.object(llm_sim, "_llm_available", return_value=True):
        check("after the search, the download is the checked page", c.post(f"/api/cases/{cid}/timeline/questions?lang=en&background=1&quick=1").get_data(as_text=True) == checked)

    # no model configured: the rule-built questionnaire, never a model call, and a "No" is a
    # verdict again -- an offline box got "Configure an AI model" (review 2026-12-21)
    with mock.patch.object(llm_sim, "_llm_available", return_value=False), mock.patch.object(
            llm_sim, "_real_llm", side_effect=AssertionError("no model call without a model")):
        url = f"/api/cases/{cid}/timeline/questions"
        off = c.post(url + "?lang=en&background=1")           # nothing to wait for
        text = c.post(url + "?lang=en&background=1&text=1").get_data(as_text=True)
    off_page = off.get_data(as_text=True)
    check("questionnaire without a model", off.status_code == 200 and 'value="yes"' in off_page,
          (off.status_code, off_page[:200]))
    check("the questions as text", text.count("\n1. ") == 1 and "<" not in text and "Yes (we know about this)" in text, text[:300])
    import re as _re0
    mo = _re0.search(r'(<script type="application/json" id="intact-answers">)(.*?)(</script>)', off_page, _re0.S)
    meta0 = json.loads(mo.group(2))
    q0 = next(q for q in meta0["questions"] if q.get("kind") == "yes_no" and q.get("finding_ids"))
    meta0["answers"] = {q0["id"]: {"answer": "no", "note": ""}}
    meta0["answered_by"], meta0["answered_at"] = "Dana (CTO)", "2026-12-21T09:00:00Z"
    ans0 = off_page[:mo.start(2)] + json.dumps(meta0).replace("<", "\\u003c") + off_page[mo.end(2):]
    r0 = c.post(f"/api/cases/{cid}/timeline/questions/import", data=ans0.encode())
    vs0 = {v.get("finding_id"): v.get("status") for v in (store.get_case(cid) or {}).get("timeline_validations") or []}
    check("offline: a No is a true-positive verdict", r0.status_code == 200
          and all(vs0.get(f) == "true_positive" for f in q0["finding_ids"]), (r0.status_code, r0.get_data(as_text=True)[:300]))

    # a verdict card sent to the organisation (2026-12-21): its evidence answers, it is first in
    # the next round, and their Yes decides the card -- signed as theirs, its evidence filed
    fid = q0["finding_ids"][0]
    with app.test_request_context():
        card = actions.propose(cid, "set_verdict_many", {"finding_ids": [fid], "status": "false_positive",
                                                         "notes": "autopilot: test"}, user="autopilot", origin="autopilot")
    ev = c.get(f"/api/cases/{cid}/actions/{card['id']}/evidence")
    check("a card's evidence answers", ev.status_code == 200 and {"rows", "pictures", "against"} <= set(ev.get_json() or {}),
          ev.get_data(as_text=True)[:300])
    rk = decide(card["id"], "ask")
    check("a card goes to the organisation", rk.status_code == 200 and rk.get_json()["action"]["status"] == "asked",
          rk.get_data(as_text=True)[:300])
    with mock.patch.object(llm_sim, "_llm_available", return_value=False):
        off1 = c.post(url + "?lang=en&background=1")
    p1 = off1.get_data(as_text=True)
    mo1 = _re0.search(r'(<script type="application/json" id="intact-answers">)(.*?)(</script>)', p1, _re0.S)
    meta1 = json.loads(mo1.group(2))
    first = (meta1.get("questions") or [{}])[0]
    check("the validation is the round's first question", first.get("finding_ids") == [fid], str(first)[:300])
    meta1["answers"] = {first["id"]: {"answer": "yes", "note": ""}}
    meta1["answered_by"], meta1["answered_at"] = "Dana (CTO)", "2026-12-21T10:00:00Z"
    r1 = c.post(f"/api/cases/{cid}/timeline/questions/import",
                data=(p1[:mo1.start(2)] + json.dumps(meta1).replace("<", "\\u003c") + p1[mo1.end(2):]).encode())
    done = actions.get_action(store.get_case(cid) or {}, card["id"]) or {}
    check("their Yes decides the card, signed as theirs", r1.status_code == 200 and done.get("status") == "applied"
          and done["args"]["status"] == "known" and done.get("decided_by") == "organisation (Dana (CTO))"
          and done["args"]["notes"].startswith("answer from the organisation"), (r1.get_data(as_text=True)[:200], str(done)[:300]))
    filed = [f for f in (store.get_case(cid) or {}).get("case_files") or []
             if "Decided: expected activity, by organisation (Dana (CTO)). The evidence" in str(f.get("description"))]
    check("its evidence is filed with the decision", len(filed) == 1, [f.get("description") for f in (store.get_case(cid) or {}).get("case_files") or []][-3:])

    # the Overview tab was removed again (2026-12-21): its route is gone
    check("no overview route", c.get(f"/api/cases/{cid}/overview").status_code == 404)

    # a file over 100 MB comes to the chat in chunks first, then by upload_id, and is read like any
    # chat file (here an e-mail: notes); the finished upload is moved in, not left behind
    import os as _os
    from services.fusion import case_files as _cf
    _os.makedirs(_cf.UPLOADS_DIR, exist_ok=True)
    uid = "0123456789abcdef0123"
    body_ = b"From: dana@corp.example\nTo: ir@vendor.example\nSubject: answers\n\nThe RDP session was ours.\n"
    with open(_os.path.join(_cf.UPLOADS_DIR, uid), "wb") as fh:
        fh.write(body_)
    with open(_os.path.join(_cf.UPLOADS_DIR, uid + ".info"), "w") as fh:
        json.dump({"Size": len(body_), "MetaData": {"purpose": "case_file", "filename": "reply.eml"}}, fh)
    rb = c.post(f"/api/cases/{cid}/chat/files", data={"upload_id": uid, "file_name": "reply.eml"},
                content_type="multipart/form-data")
    fb = ((rb.get_json() or {}).get("files") or [{}])[0]
    check("a big chat file by upload id is read like any chat file", rb.status_code == 200
          and fb.get("kind") == "notes" and fb.get("status") != "failed", rb.get_data(as_text=True)[:300])
    check("the finished upload is moved in, not left behind", not _os.path.exists(_os.path.join(_cf.UPLOADS_DIR, uid))
          and not _os.path.exists(_os.path.join(_cf.UPLOADS_DIR, uid + ".info")))

    # a case with nothing to ask gets no empty page (QA: "0 question(s)" sent on Default)
    empty = c.post("/api/cases", json={"name": "nothing to ask"}).get_json()
    eid = empty.get("case_id") or empty.get("id")
    r = questionnaire(eid, "en")
    check("no questionnaire for a case with nothing to ask", r.status_code == 409 and "nothing to ask" in
          (r.get_json() or {}).get("error", ""), (r.status_code, r.get_data(as_text=True)[:200]))

    # the answered page comes back through the chat and through External data
    import re as _re
    page = questionnaire(cid, "en").get_data(as_text=True)
    check("page titled for the organisation", "Questions for the organisation" in page, page[:300])
    m = _re.search(r'(<script type="application/json" id="intact-answers">)(.*?)(</script>)', page, _re.S)
    meta = json.loads(m.group(2))
    meta["answers"] = {q["id"]: {"answer": "no", "note": "nobody here"} for q in meta["questions"][:1]}
    meta["answered_by"], meta["answered_at"] = "Dana (CTO)", "2026-12-20T12:00:00Z"
    answered = page[:m.start(2)] + json.dumps(meta).replace("<", "\\u003c") + page[m.end(2):]
    r = c.post(f"/api/cases/{cid}/chat/files", data={"files": [(io.BytesIO(answered.encode()), "answers.html")]},
               content_type="multipart/form-data")
    f0 = (r.get_json() or {}).get("files") or [{}]
    check("answered page dropped in the chat is imported", r.status_code == 200 and f0[0].get("kind") == "answers"
          and f0[0].get("status") == "imported", r.get_data(as_text=True)[:400])
    msgs = [m_ for t in c.get(f"/api/cases/{cid}/chat").get_json()["threads"] for m_ in t["messages"]]
    check("the import is reported in the chat", any("Answers from" in (x.get("content") or "") for x in msgs), msgs[-2:])
    from services.fusion import case_files as _cfiles
    files = _cfiles.listing(store.get_case(cid) or {})
    check("the answered page is kept as a case file",
          any("Answers from the organisation" in str(x.get("name")) for x in files), str(files)[:300])
    r = c.post(f"/api/cases/{cid}/files", data={"file": (io.BytesIO(answered.encode()), "answers.html"),
                                               "name": "answers", "description": "from the CTO"},
               content_type="multipart/form-data")
    check("answered page uploaded in External data is imported", r.status_code in (200, 201), r.get_data(as_text=True)[:300])
    other = page.replace(meta["export_id"], "0000000000000000")
    r = c.post(f"/api/cases/{cid}/chat/files", data={"files": [(io.BytesIO(other.encode()), "x.html")]},
               content_type="multipart/form-data")
    check("a page this case never sent is refused", ((r.get_json() or {}).get("files") or [{}])[0].get("status") == "failed",
          r.get_data(as_text=True)[:300])

    # one chat: an old "autopilot" tab is folded into the chat autopilot writes in, on open
    store._ws().mutate_run_details(cid, lambda x: (x.setdefault("chat_threads", {}).update(
        autopilot=[{"role": "user", "content": "Autopilot run", "author": "autopilot", "ts": "2026-01-01T00:00:00Z"},
                   {"role": "assistant", "content": "applied 1", "ts": "2026-01-01T00:00:01Z"}]),
        x.update(autopilot={"enabled": True, "by": "dana"})))
    threads = {t["user"] for t in c.get(f"/api/cases/{cid}/chat").get_json()["threads"]}
    check("the autopilot tab is folded into one chat on open", "autopilot" not in threads and "dana" in threads, threads)

    sm = c.get(f"/api/cases/{cid}/org_questions?summary=1").get_json()
    check("Ask the organisation: one count", {"questions", "requests", "open"} <= set(sm), sm)
    # one Ask: when the model hands the question to the lead agent, the chat answers 202 + a run
    from services.fusion import llm_sim as _ls
    with mock.patch.object(store, "chat_case", side_effect=_ls.ChatEscalate("how did they get in?")), \
            mock.patch("routes.case_routes._deep_run", lambda *a, **k: None):
        r = c.post(f"/api/cases/{cid}/chat", json={"question": "Solve this case: how did they get in?"})
    check("a broad question becomes an investigation", r.status_code == 202 and
          str((r.get_json() or {}).get("deep_run_id", "")).startswith("deep:"), r.get_data(as_text=True)[:300])

    cp = c.get(f"/api/cases/{cid}/containment").get_json()
    check("containment plan answers with markdown", "markdown" in cp and isinstance(cp.get("hosts"), list), cp)
    md = c.get(f"/api/cases/{cid}/missing_data").get_json()
    check("missing data answers", "external" in md and "system" in md, md)
    mdh = c.get(f"/api/cases/{cid}/missing_data?lang=he").get_json()
    check("missing data in Hebrew", mdh.get("language") == "he", mdh.get("language"))

    st = c.get(f"/api/cases/{cid}/autopilot").get_json()
    check("autopilot is on for a new case", st.get("enabled") is True, st)
    check("autopilot switched off", c.post(f"/api/cases/{cid}/autopilot", json={"enabled": False}).status_code == 200
          and c.get(f"/api/cases/{cid}/autopilot").get_json().get("enabled") is False)
    check("a run while off -> 409", c.post(f"/api/cases/{cid}/autopilot", json={"run": True}).status_code == 409)
    c.post(f"/api/cases/{cid}/autopilot", json={"enabled": True})
    check("a run starts -> 202", c.post(f"/api/cases/{cid}/autopilot", json={"run": True}).status_code == 202)
    check("enabled must be a boolean", c.post(f"/api/cases/{cid}/autopilot", json={"enabled": "yes"}).status_code == 400)
    time.sleep(1.0)
    ib = c.get("/api/cases/inbox").get_json()
    check("the inbox answers", isinstance(ib.get("cases"), list), ib)

    # --- rights: a signed-in session whose user is not on this box may not decide ----
    a = propose("set_host_status", {"host": "WS-12", "status": "clean"})
    with c.session_transaction() as sess:
        sess["uid"] = "nobody-here"
    check("an unknown user cannot apply a card (403)", decide(a["id"]).status_code == 403)
    check("nor undo one (403)", c.post(f"/api/cases/{cid}/actions/{a['id']}/undo").status_code == 403)
    check("nor start a deep investigation (403)",
          c.post(f"/api/cases/{cid}/deep", json={"question": "q"}).status_code == 403)
    check("the card is still waiting", actions.get_action(store.get_case(cid), a["id"])["status"] == "pending")
    with c.session_transaction() as sess:
        sess.pop("uid", None)
except Exception:
    traceback.print_exc()
    FAIL.append("exception")

print(f"\n{len(FAIL)} FAILED: {FAIL}" if FAIL else "\nALL PASS")
sys.exit(1 if FAIL else 0)
