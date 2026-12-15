"""Questions for IT: export open Timeline rows as a page IT answers, import the answers.

An incident turns on questions only the organisation can answer ("did pbeesly run
this PowerShell?"). The analyst exports the open rows as ONE self-contained HTML page
(no server, works offline), IT answers Yes / No or leaves a question empty, saves the
page, and the analyst imports it: Yes is Known, No is True positive, empty changes
nothing. A row the analyst decided after the export keeps the analyst's verdict.

What goes in, so IT is not handed 2,000 rows: the story steps first, then critical,
then high, only rows nobody has decided, one question per (rule, host, user), capped.
"""
from __future__ import annotations

import html
import json
import re
import secrets
from datetime import datetime, timezone

from . import render, secret_args, story

MAX_QUESTIONS = 40
FLOOR = ("critical", "high")
KIND = "intact-it-questions"
_ANS = {"yes": "known", "no": "true_positive"}

# (pattern on the detection name, question). {user} {host} {when} are filled in; the
# command, when there is one, is shown under the question. First match wins.
_TEMPLATES = (
    (r"powershell|encoded|base64", "Ask {user} whether they ran this PowerShell on {host} at {when}."),
    (r"scheduled task|schtasks", "Ask {user} whether they created this scheduled task on {host} at {when}."),
    (r"service", "Was this service installed on {host} at {when} by IT ({user})?"),
    (r"account created|new user|added to .*(group|admins)|user added",
     "Was this account change on {host} at {when} made by IT ({user})?"),
    (r"remote desktop|\brdp\b|logon|psexec|winrm|remote", "Ask {user} whether they connected to {host} remotely at {when}."),
    (r"7z|7za|archive|rar|zip|upload|exfil|transfer|lolbin|file sharing",
     "Ask {user} whether they packed or sent these files from {host} at {when}."),
    (r"mimikatz|lsass|credential|rubeus|kerberos|dump|replication",
     "Is a security or admin tool that reads passwords expected on {host} at {when} ({user})?"),
    (r"defender|antivirus|firewall|log(s)? cleared|eventlog|rule.*deleted",
     "Did IT change the security settings on {host} at {when} ({user})?"),
)


def _question(title, user, host, when) -> str:
    low = (title or "").lower()
    who = user or "the user of this computer"
    for pat, q in _TEMPLATES:
        if re.search(pat, low):
            return q.format(user=who, host=host, when=when)
    # The fallback names WHAT happened: "was this expected?" alone left IT guessing.
    what = re.sub(r"^(SIGMA|YARA|Hayabusa|Chainsaw):\s*", "", (title or "").rsplit(" on ", 1)[0]).strip()
    return f"Was this expected on {host} at {when} ({who}): {what}?"


def _when(ts) -> str:
    t = render.fmt_ts(ts) if ts else ""
    return f"{t[:10]} {t[11:16]} UTC" if t else "an unknown time"


def select(graph, d, *, stories=None, limit=MAX_QUESTIONS) -> list:
    """The questions, most important first: [{id, finding_ids, watermarks, title, host,
    user, when, severity, story, question, command}]."""
    verdicts = render.analyst_verdict_map(d.get("dispositions"), d.get("timeline_validations"), graph)
    in_story = {}
    for st in (stories or {}).get("stories") or []:
        for s in st.get("steps") or []:
            for i in s.get("finding_ids") or []:
                in_story[i] = st["n"]
    ran, _logons = story._relations(graph)
    norm = render._title_normaliser(graph)
    groups = {}
    for f in graph.findings:
        # row_verdict, not the row's own ids: a part the analyst marked True positive
        # decides the row, and IT's "Yes" must not override it (review 2026-12-02).
        if f.kind == "dispositioned" or render.row_verdict(f, verdicts) is not None:
            continue
        sev = getattr(f, "orig_severity", None) or f.severity
        if f.id not in in_story and sev not in FLOOR:
            continue
        users = sorted({story._uname(u) for e in (f.entity_ids or []) for u in ran.get(e, ()) if u.startswith("user:")}
                       | {story._uname(story._user(e)) for e in (f.entity_ids or []) if e.startswith("account:") and story._user(e)})
        hosts = [render._host_label(graph, a) for a in (f.asset_ids or [])]
        rule = story._TAIL.sub("", render._rule_key(norm, f)).strip()
        key = (rule, tuple(hosts), tuple(users[:1]))
        g = groups.setdefault(key, {"fs": [], "sev": sev, "users": users, "hosts": hosts, "rule": rule})
        g["fs"].append(f)
        if render.sev.rank(sev) > render.sev.rank(g["sev"]):
            g["sev"] = sev
    rank = lambda g: (min((in_story.get(f.id, float("inf")) for f in g["fs"])), -render.sev.rank(g["sev"]),  # noqa: E731
                      min(f.ts or "~" for f in g["fs"]))
    out = []
    ranked = sorted(groups.values(), key=rank)
    select.total = len(ranked)            # said on the page: "40 of N", never a silent cap
    for g in ranked[:limit]:
        fs = sorted(g["fs"], key=lambda f: f.ts or "")
        first = fs[0]
        det = (render.finding_detail(graph, first, max_details=1).get("evidence_details") or [{}])[0]
        cmd = secret_args.hide(str(det.get("ev_cmdline") or ""))[0][:400]
        host = ", ".join(g["hosts"][:3]) or "an unknown host"
        user = ", ".join(g["users"][:2])
        out.append({"id": f"q{len(out) + 1}", "finding_ids": [f.id for f in fs],
                    "watermarks": {f.id: f.watermark() for f in fs},
                    "title": first.title, "host": host, "user": user, "when": _when(first.ts),
                    "count": len(fs), "severity": g["sev"], "story": in_story.get(first.id),
                    "question": _question(first.title, user, host, _when(first.ts)), "command": cmd})
    return out


def _json_in_html(obj) -> str:
    """JSON safe inside <script>: '</script>' or '<!--' in a command line cannot end it."""
    return json.dumps(obj, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e")


def export_html(case_id, case_name, questions, *, product_version="", exported_by="", total=None) -> tuple:
    """(html, export record). Everything is escaped: the page shows case data (command
    lines, user names) to someone outside the analyst team, in their own browser."""
    eid = secrets.token_hex(8)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = {"kind": KIND, "version": 1, "case_id": case_id, "export_id": eid, "exported_at": now,
            "product_version": product_version, "questions": [
                {k: q[k] for k in ("id", "finding_ids", "watermarks", "title", "host", "when")} for q in questions],
            "answers": {}, "answered_by": "", "answered_at": ""}
    e = html.escape
    rows = []
    for q in questions:
        qid = e(q["id"])
        extra = (f" · {q['count']} times" if q["count"] > 1 else "") + \
                (f" · part of story {q['story']}" if q.get("story") else "")
        rows.append(
            f'<div class="q" data-q="{qid}"><div class="qt"><b>{e(q["id"][1:])}.</b> {e(q["question"])}</div>'
            f'<div class="meta">{e(q["title"])}{e(extra)}</div>'
            + (f'<pre>{e(q["command"])}</pre>' if q.get("command") else "")
            + f'<div class="a"><label><input type="radio" name="{qid}" value="yes"> Yes, this was expected</label>'
              f'<label><input type="radio" name="{qid}" value="no"> No, nobody here did this</label>'
              f'<label><input type="radio" name="{qid}" value=""> I don&#39;t know</label>'
              f'<input class="note" name="{qid}-note" placeholder="Comment (optional)"></div></div>')
    n = f"{len(questions)} of {total}" if total and total > len(questions) else str(len(questions))
    page = _PAGE.format(title=e(f"Questions for IT — {case_name}"), case=e(case_name), n=n,
                        when=e(now[:10]), rows="\n".join(rows), meta=_json_in_html(meta))
    # The ids this export may write: an import accepts nothing else (review 2026-12-02:
    # an edited file could otherwise set a verdict on any row of the case).
    return page, {"export_id": eid, "exported_at": now, "questions": len(questions), "by": exported_by,
                  "finding_ids": sorted({str(i) for q in questions for i in q["finding_ids"]})}


_META = re.compile(r'<script type="application/json" id="intact-answers">(.*?)</script>', re.S)


def parse(page: str) -> dict:
    """The answers block of a returned page, validated. The page came back from outside:
    only this one JSON block is read, nothing in it runs."""
    m = _META.search(page or "")
    if not m:
        raise ValueError("this is not an Intact questions page (no answers block)")
    meta = json.loads(m.group(1))
    if not isinstance(meta, dict) or meta.get("kind") != KIND:
        raise ValueError("this is not an Intact questions page")
    if not isinstance(meta.get("answers"), dict) or not isinstance(meta.get("questions"), list):
        raise ValueError("the answers block is damaged")
    return meta


def plan(meta, d, case_id, *, allowed, current=None) -> dict:
    """{items: [{finding_id, status, title}], answered, skipped, changed, unknown}: what
    an import would write. Only answered questions, and only rows the export itself
    held (`allowed`: the file is not trusted to name them). A row the analyst decided
    after the export keeps the analyst's verdict; a row with new activity since the
    export (`current` watermarks differ) is left for the analyst -- IT answered about
    what they saw, not about what came after."""
    if meta.get("case_id") != case_id:
        raise ValueError("these answers belong to another case")
    exported = str(meta.get("exported_at") or "").rstrip("Z")
    stamp = lambda r: str(r.get("at") or r.get("ts") or "").rstrip("Z")          # noqa: E731
    later = {v.get("finding_id") for v in d.get("timeline_validations") or []
             if isinstance(v, dict) and stamp(v) >= exported} | \
            {x.get("target") for x in d.get("dispositions") or [] if isinstance(x, dict) and stamp(x) >= exported}
    items, skipped, changed, answered = [], [], [], 0
    qs = [q for q in meta["questions"] if isinstance(q, dict)]
    by_id = {str(q.get("id")): q for q in qs}
    for qid, a in meta["answers"].items():
        q = by_id.get(str(qid))
        st = _ANS.get(str(a.get("answer") if isinstance(a, dict) else a).lower())
        if not q or not st:
            continue
        answered += 1
        ids = q.get("finding_ids") if isinstance(q.get("finding_ids"), list) else []
        wms = q.get("watermarks") if isinstance(q.get("watermarks"), dict) else {}
        for fid in (i for i in ids if isinstance(i, str) and i in allowed):
            if fid in later:
                skipped.append(fid)
            elif current is not None and current.get(fid) != wms.get(fid):
                changed.append(fid)
            else:
                items.append({"finding_id": fid, "status": st, "title": str(q.get("title", ""))[:300]})
    return {"items": items, "answered": answered, "skipped": skipped, "changed": changed,
            "unknown": max(len(qs) - answered, 0)}


_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body{{font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#1f2328;background:#fff}}
h1{{font-size:22px;margin:0 0 4px}} .lead{{color:#57606a;margin:0 0 16px}}
.box{{border:1px solid #d0d7de;border-radius:8px;padding:12px 14px;margin:0 0 16px;background:#f6f8fa}}
.q{{border:1px solid #d0d7de;border-radius:8px;padding:12px 14px;margin:0 0 12px}}
.qt{{font-size:15px;margin:0 0 4px}} .meta{{color:#57606a;font-size:12px}}
pre{{background:#f6f8fa;border:1px solid #d0d7de;border-radius:6px;padding:8px;white-space:pre-wrap;word-break:break-all;font-size:12px}}
.a{{display:flex;gap:16px;flex-wrap:wrap;align-items:center;margin-top:8px}}
.a label{{cursor:pointer}} .note{{flex:1 1 220px;padding:5px 8px;border:1px solid #d0d7de;border-radius:6px}}
button{{font:inherit;padding:10px 18px;border:0;border-radius:6px;background:#1f6feb;color:#fff;cursor:pointer}}
input[type=text]{{padding:6px 8px;border:1px solid #d0d7de;border-radius:6px;min-width:260px}}
</style></head><body>
<h1>Questions for IT</h1>
<p class="lead">{case} · {n} question(s) · prepared {when}</p>
<div class="box"><b>Leave a question empty if you don't know.</b> Answer only what you are sure of:
"Yes" means it was expected (IT, a known user, a planned job); "No" means nobody here did it.
When you are done, press <b>Save answers</b> at the bottom and send the saved file back.
<p><label>Your name: <input type="text" id="who" autocomplete="name"></label></p></div>
{rows}
<p><button type="button" onclick="saveAnswers()">Save answers</button> <span id="saved"></span></p>
<script type="application/json" id="intact-answers">{meta}</script>
<script>
// The page saves ITSELF: answers go into the JSON block above and the whole page is
// downloaded as a new file (a browser cannot overwrite the file it opened).
(function(){{
  var m=JSON.parse(document.getElementById('intact-answers').textContent);
  document.getElementById('who').value=m.answered_by||'';
  Object.keys(m.answers||{{}}).forEach(function(q){{
    var a=m.answers[q]||{{}};
    document.querySelectorAll('input[name="'+q+'"]').forEach(function(r){{ if(r.value===(a.answer||'')) r.checked=true; }});
    var n=document.querySelector('input[name="'+q+'-note"]'); if(n) n.value=a.note||'';
  }});
}})();
function saveAnswers(){{
  var el=document.getElementById('intact-answers'), m=JSON.parse(el.textContent), out={{}};
  m.questions.forEach(function(q){{
    var r=document.querySelector('input[name="'+q.id+'"]:checked'), n=document.querySelector('input[name="'+q.id+'-note"]');
    var a=r?r.value:'', note=n?n.value.trim():'';
    if(a||note) out[q.id]={{answer:a,note:note}};
    document.querySelectorAll('input[name="'+q.id+'"]').forEach(function(x){{ if(x.checked) x.setAttribute('checked',''); else x.removeAttribute('checked'); }});
    if(n) n.setAttribute('value',note);
  }});
  m.answers=out; m.answered_by=document.getElementById('who').value.trim(); m.answered_at=new Date().toISOString();
  document.getElementById('who').setAttribute('value',m.answered_by);
  el.textContent=JSON.stringify(m).replace(/</g,'\\\\u003c').replace(/>/g,'\\\\u003e');
  var blob=new Blob(['<!doctype html>\\n'+document.documentElement.outerHTML],{{type:'text/html'}});
  var a=document.createElement('a'); a.href=URL.createObjectURL(blob);
  a.download=(document.title.replace(/[^A-Za-z0-9._-]+/g,'_')||'answers')+'-answered.html';
  document.body.appendChild(a); a.click(); a.remove();
  document.getElementById('saved').textContent='Saved — send the downloaded file back.';
}}
</script></body></html>"""
