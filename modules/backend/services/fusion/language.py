"""Answering in the analyst's language.

The chat and the lead agent only exist with a model, so the MODEL decides which language
to answer in: instruction() tells it how (the language of the analyst's latest message;
Hebrew prose with English technical terms in it is Hebrew; names stay as written). A
letter count deciding for it got the hard cases wrong in both directions.

detect() is only for the chat's few FIXED replies that never reach a model (the typed
"confirm" path in store.chat_case): it takes the technical tokens out first (code spans,
URLs, paths, DOMAIN\\user, host-like names, IPs, hashes) and lets the prose left decide.
"""
from __future__ import annotations

import re

_TECH = re.compile(
    r"`[^`]*`"                                   # code spans
    r"|https?://\S+"                             # URLs
    r"|[A-Za-z]:\\\S*|\\\\\S+|/[\w./-]{2,}"      # Windows / UNC / POSIX paths
    r"|\b[\w.-]+\\[\w.$-]+"                      # DOMAIN\user
    r"|\b[\w.+-]+@[\w.-]+\.\w+"                  # e-mail
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"              # IPv4
    r"|\b[0-9a-fA-F]{32,64}\b"                   # hashes
    r"|\b(?=[\w.-]*\d)[A-Za-z][\w.-]*\b"         # host-like: WS-12, svc.exe, T1059.001, 4624
    r"|\b[\w-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|sys|evtx|zip|7z|csv|json|log)\b",
    re.I)
_HE = re.compile(r"[\u0590-\u05FF]")
_LATIN = re.compile(r"[A-Za-z]")


def detect(text) -> str:
    """'he' or 'en' for what the analyst typed."""
    prose = _TECH.sub(" ", str(text or ""))
    he, la = len(_HE.findall(prose)), len(_LATIN.findall(prose))
    if he == 0:
        return "en"
    return "he" if he * 3 >= he + la else "en"


def instruction() -> str:
    """Appended to the chat's and the lead agent's prompts: the model picks the language."""
    return ("\n\nLANGUAGE: answer in the language of the analyst's LATEST message. A message whose "
            "prose is Hebrew is Hebrew even when it is full of English host names, accounts, commands, "
            "paths or tool names, and when English words are glued to Hebrew prefixes (הevtx, בserver, "
            "לadmin, והamcache); one Hebrew word in an English sentence does not make it Hebrew. In "
            "Hebrew, write clear professional Hebrew and keep host names, account names, commands, file "
            "paths, IPs, domains, hashes, event ids and tool or technique names exactly as written (Latin "
            "letters, not translated or transliterated); verdict words: תקין-ידוע (Known), חיובי אמיתי "
            "(True Positive), חיובי שגוי (False Positive), ממתין (Pending). A proposal's `why` is in the "
            "same language as your answer.")


# The chat's own fixed replies (store.chat_case), by language.
TEXT = {
    "en": {
        "offer": ("_Did you mean to mark_ **{label}** _as {verdict} ({attribution})? Apply it on the card "
                  "below, or reply_ **confirm**_. Anything else — including 'yes' — leaves the finding "
                  "exactly as it is._"),
        "marked_busy": ("Marked **{label}** as {verdict} ({attribution}) — saved. A fuse is already running, "
                        "so the re-fuse that applies it is queued to run when that one finishes."),
        "marked": ("Marked **{label}** as {verdict} ({attribution}). It is suppressed from active findings "
                   "and no longer drives host risk; the case was re-fused. Say 'environment' to suppress "
                   "it fleet-wide."),
        "kept": "Kept **{label}** as-is — nothing was changed.",
    },
    "he": {
        "offer": ("_האם התכוונת לסמן את_ **{label}** _כ-{verdict} ({attribution})? אפשר לאשר בכרטיס "
                  "למטה, או להשיב_ **אשר**_. כל תשובה אחרת — כולל 'כן' — משאירה את הממצא כפי שהוא._"),
        "marked_busy": ("**{label}** סומן כ-{verdict} ({attribution}) ונשמר. איחוד נתונים כבר רץ, "
                        "ולכן האיחוד שיחיל את הסימון ירוץ כשהנוכחי יסתיים."),
        "marked": ("**{label}** סומן כ-{verdict} ({attribution}). הוא הוסר מהממצאים הפעילים ואינו משפיע "
                   "יותר על סיכון המחשב; התיק אוחד מחדש. כתוב 'environment' כדי להסתיר אותו בכל הארגון."),
        "kept": "**{label}** נשאר כפי שהוא — לא שונה דבר.",
    },
}


def text(lang, key, **kw) -> str:
    return TEXT.get(lang if lang in TEXT else "en", TEXT["en"])[key].format(**kw)
