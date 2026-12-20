"""The intake interview: what the analyst is told before the evidence is read.

A new case's chat opens by asking what happened -- the questions depend on the
case's mode (case_mode.py): an incident response wants what was noticed, where,
and what was already done; a threat hunt wants why now and what is normal here.

The answers are the customer's own account, so they are stored exactly as an
analyst-attached incident-notes file (case_files.add with data_type "notes"):
chat, the report's External data section and the lead agent already read those
as "reported, not verified" (external_logs.reported_facts), and the text stays
searchable. Nothing new reads them; nothing new can forget to.

d["intake"] records only whether the interview was answered or skipped, so the
chat asks once.
"""
from __future__ import annotations

import io
import re

from . import case_mode

ANSWERED, SKIPPED = "answered", "skipped"
ANSWER_MAX = 10_000          # per answer: an interview, not a log export (those go to External data)

# (id, English, Hebrew, why). The why is for the analyst, never shown to the customer.
_IR = (
    ("noticed", "What was noticed, and when? (an alert, a ransom note, a user's report, odd traffic)",
     "מה זוהה ומתי? (התראה, הודעת כופר, דיווח של משתמש, תעבורה חריגה)",
     "Anchors the time window and the first lead to check against the evidence."),
    ("scope", "Which computers, servers and user accounts are involved or suspected?",
     "אילו מחשבים, שרתים וחשבונות משתמש מעורבים או חשודים?",
     "Tells the investigation which hosts and accounts to collect from first."),
    ("actions", "What has already been done? (isolated, passwords reset, reimaged, antivirus run, backups restored)",
     "מה כבר נעשה? (בידוד, איפוס סיסמאות, התקנה מחדש, סריקת אנטי-וירוס, שחזור מגיבוי)",
     "A reimaged or cleaned host has lost evidence; a reset explains later failed logons."),
    ("iocs", "Are there known indicators? (file names, hashes, IP addresses, domains, e-mail senders)",
     "האם ידועים אינדיקטורים? (שמות קבצים, hash, כתובות IP, דומיינים, שולחי דוא\"ל)",
     "Indicators are searched across every collection and attached log."),
    ("impact", "What is the business impact? (systems down, data exposed, money lost, regulators involved)",
     "מה ההשפעה העסקית? (מערכות מושבתות, מידע שנחשף, נזק כספי, מעורבות רגולטור)",
     "Sets the report's priority and what the customer needs answered first."),
    ("why", "Why do you think this is an incident and not normal activity?",
     "למה לדעתכם זהו אירוע אבטחה ולא פעילות רגילה?",
     "Separates what was seen from what is believed; the beliefs are checked, not assumed."),
)
_HUNT = (
    ("trigger", "Why hunt now? (a tip, a vendor or government advisory, an indicator, a peer's incident, a routine review)",
     "למה לבצע ציד עכשיו? (מידע מודיעיני, התרעה של ספק או רשות, אינדיקטור, אירוע אצל ארגון אחר, בדיקה שגרתית)",
     "A specific trigger is searched for first; a routine review reads everything evenly."),
    ("normal", "What is normal here? (admin and remote tools in use, backup and update jobs, scanners, IT accounts)",
     "מה נחשב כאן לפעילות רגילה? (כלי ניהול ושליטה מרחוק, גיבויים ועדכונים, סורקים, חשבונות IT)",
     "Known tools and accounts are what a hunt would otherwise raise as suspicious."),
    ("scope", "What is in scope? (which sites, servers, user groups; anything to leave out)",
     "מה בתחום הבדיקה? (אילו אתרים, שרתים, קבוצות משתמשים; מה להחריג)",
     "Keeps collection and the report to the hosts the customer asked about."),
    ("range", "What time range should we look at?",
     "איזה טווח זמן לבדוק?",
     "The window every search and the report are scoped to."),
    ("concerns", "Is anything already worrying you? (a person, a system, a recent change)",
     "האם משהו כבר מדאיג אתכם? (אדם, מערכת, שינוי שנעשה לאחרונה)",
     "A concern names where to look first; it is checked, not assumed."),
    ("contacts", "Who can confirm what is expected? (IT, the server owners, security team)",
     "מי יכול לאשר מה צפוי? (IT, אחראי השרתים, צוות האבטחה)",
     "The people the questions for the organisation go to."),
)
_INTRO = {
    (case_mode.IR, "en"): "**Before I read the evidence, tell me what happened.** Answer what you know -- "
                          "skip anything you don't. Your answers are kept as the customer's account "
                          "(reported, not verified) and every one is checked against the evidence.",
    (case_mode.IR, "he"): "**לפני שאני קורא את הראיות, ספרו לי מה קרה.** ענו על מה שידוע לכם "
                          "ודלגו על השאר. התשובות נשמרות כגרסת הלקוח (דווח, לא אומת) "
                          "וכל אחת מהן נבדקת מול הראיות.",
    (case_mode.HUNT, "en"): "**Before I start the hunt, tell me about this environment.** Answer what you know -- "
                            "skip anything you don't. Knowing what is normal here keeps routine work "
                            "out of the findings.",
    (case_mode.HUNT, "he"): "**לפני שמתחילים בציד, ספרו לי על הסביבה.** ענו על מה שידוע לכם "
                            "ודלגו על השאר. הידיעה מה רגיל כאן מונעת מפעילות שגרתית להופיע כממצא.",
}


def language(d=None, lang=None) -> str:
    """'he' or 'en': the parameter, else the case's report language."""
    v = str(lang or (d or {}).get("language") or "").strip().lower()
    return "he" if v.startswith(("he", "iw")) or v == "עברית" else "en"


def interview(d, lang=None) -> dict:
    """{mode, language, intro (markdown), questions: [{id, text, why}]} for the case."""
    mode, lg = case_mode.of(d), language(d, lang)
    qs = _HUNT if mode == case_mode.HUNT else _IR
    return {"mode": mode, "language": lg, "intro": _INTRO[(mode, lg)],
            "questions": [{"id": i, "text": he if lg == "he" else en, "why": why} for i, en, he, why in qs]}


def is_pending(d) -> bool:
    """True for a new case whose interview was neither answered nor skipped. A case
    the analyst already chatted in, or that already holds incident notes, is not new:
    asking there would interrupt work already under way."""
    d = d or {}
    if (d.get("intake") or {}).get("status") in (ANSWERED, SKIPPED):
        return False
    threads = d.get("chat_threads") if isinstance(d.get("chat_threads"), dict) else {}
    if d.get("chat_messages") or any(threads.values()):
        return False
    return not any(isinstance(x, dict) and x.get("data_type") == "notes" for x in d.get("case_files") or [])


def _text(d, answers, lang) -> str:
    """The answers as plain lines: question, then answer. One answer per line keeps the
    notes reader's fact-to-line grounding (external_logs._fact_grounded) working."""
    if isinstance(answers, str):
        return answers.strip()[:ANSWER_MAX * 6]
    asked = {q["id"]: q["text"] for q in interview(d, lang)["questions"]}
    out = []
    for qid, a in (answers or {}).items():
        a = re.sub(r"[ \t]+", " ", str(a or "")).strip()[:ANSWER_MAX]
        if a:
            out.append(f"Q: {asked.get(str(qid), str(qid)[:200])}\nA: {a}")
    return "\n\n".join(out)


def _mark(case_id, status, user, **extra) -> None:
    from . import store
    store._merge_case_details(case_id, {"intake": {"status": status, "by": str(user or "")[:80],
                                                   "at": store._now_iso(), **extra}})


def save_notes(case_id, text, *, name, description, file_name) -> dict:
    """Text the organisation gave us, stored as an incident-notes attachment (the
    existing mechanism every reader already knows). {item} or {error}."""
    from . import case_files, external_logs
    raw = (text or "").encode("utf-8")
    if not raw.strip():
        return {"error": "nothing to save: every answer is empty"}
    return case_files.add(case_id, io.BytesIO(raw), file_name, name=name, description=description,
                          source="other", data_type=external_logs.NOTES)


def save_answers(case_id, answers, user) -> dict:
    """Store the interview answers (dict {question id: answer} or one free text) as the
    case's incident notes, and mark the interview answered. {ok, item} or {error}."""
    from . import store
    d = store.get_case(case_id)
    if not d:
        return {"error": "case not found"}
    if not isinstance(answers, (dict, str)):
        return {"error": "answers must be {question id: text} or one text"}
    lg = language(d)
    body = _text(d, answers, lg)
    head = (f"Intake interview ({case_mode.of(d).replace('_', ' ')}), answered by "
            f"{str(user or 'the analyst')[:80]} on {store._now_iso()[:16].replace('T', ' ')} UTC")
    stamp = re.sub(r"\D", "", store._now_iso())[:14]
    item = save_notes(case_id, f"{head}\n\n{body}" if body else "", name="Intake interview",
                      description="What the analyst was told when the case was opened: the customer's "
                                  "account, reported and not verified.",
                      file_name=f"intake-interview-{stamp}.txt")
    if item.get("error"):
        return item
    _mark(case_id, ANSWERED, user, file_id=item.get("id"), run_id=item.get("run_id"), language=lg)
    return {"ok": True, "item": item}


def skip(case_id, user) -> dict:
    """The analyst chose not to answer: the chat stops asking."""
    from . import store
    if not store.get_case(case_id):
        return {"error": "case not found"}
    _mark(case_id, SKIPPED, user)
    store.log_case_event(case_id, "Chat · intake interview skipped", "info", f"by {str(user or '')[:80]}")
    return {"ok": True}


def save_org_answers(case_id, notes, who="") -> dict:
    """The free-text answers an imported questions page carried (it_questions.plan's
    "notes"), stored as incident notes: what the organisation said is the customer's
    account, read by chat and the report like the interview -- never a verdict."""
    lines = []
    for n in notes or []:
        if not isinstance(n, dict) or not (n.get("note") or n.get("answer")):
            continue
        ans = " ".join(x for x in (str(n.get("answer") or "").capitalize(), str(n.get("note") or "")) if x)
        refs = f" [rows: {', '.join(n.get('finding_ids') or [])}]" if n.get("finding_ids") else ""
        lines.append(f"Q: {str(n.get('question') or '')[:500]}{refs}\nA: {ans[:ANSWER_MAX]}")
    if not lines:
        return {"error": "no written answers to save"}
    who = str(who or "the organisation")[:80]
    return save_notes(case_id, f"Answers from {who} to the questions for the organisation\n\n" + "\n\n".join(lines),
                      name=f"Answers from {who}",
                      description="Written answers from the questions page sent to the organisation: "
                                  "their account, reported and not verified.",
                      file_name="questions-answers.txt")
