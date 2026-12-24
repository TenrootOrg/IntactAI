"""What evidence the case is MISSING, and how to get each piece.

Every gap is tied to a story step (or a high lead) that makes it matter, and is one of:
  external  only the organisation holds it (proxy, firewall, DNS, VPN, identity provider,
            mail, cloud audit, EDR, backup): a ready-to-send request with the exact window,
            hosts, accounts, indicators and a format the case ingests (External data);
  system    the appliance can fetch it itself: a collect_artifact proposal for the chat
            (Velociraptor on a case host), or a page a person starts (memory image).
A gap the case already covers (an attached log of that kind over the window, the artifact
collected on that host, a cloud or memory run) is listed under "have" instead.

Deterministic and generic: tactics, ATT&CK ids and words, never a product's detection
name. All reader-facing text sits in TEXT so a language is one more dict (en, he).

  gaps(case_id, d=None, g=None, language="en") -> {"external", "system", "have", "notes", "markdown"}
  as_org_questions(result) -> questionnaire items for the organisation
  READ_TOOLS {"missing_data": ...} (actions.registry merges it into the chat's reads)
"""
from __future__ import annotations

import re
from datetime import timedelta

from . import keys

# -- reader-facing text (en / he); names, hosts and indicators stay as they are --------
TEXT = {
    "en": {
        "src": {"proxy": "web proxy / secure web gateway log", "dns": "DNS resolver query log",
                "firewall": "perimeter firewall log", "vpn": "VPN / remote-access gateway log",
                "idp": "identity provider sign-in and audit log (Entra ID / Okta / Active Directory)",
                "mail": "mail gateway message trace and mailbox audit log",
                "cloud": "cloud audit log (AWS CloudTrail / Microsoft 365 unified audit log)",
                "edr": "EDR console alerts and telemetry", "backup": "backup system job and audit log"},
        "fmt": {"proxy": "CSV or JSON with time, source host/IP, user, URL, domain, action and bytes",
                "dns": "CSV or JSON with time, client IP, query name and answer",
                "firewall": "CSV, CEF or syslog with time, source and destination IP and port, action and bytes",
                "vpn": "CSV or syslog with time, account, source IP, assigned IP and session start and end",
                "idp": "CSV or JSON of sign-ins and directory changes (account created, group membership, "
                       "password or MFA reset)",
                "mail": "CSV (time, sender, recipient, subject, attachment names and hashes, verdict) plus the "
                        "mailbox audit log as CSV or JSON",
                "cloud": "JSON as the console exports it",
                "edr": "CSV or JSON of alerts and process, file and network events",
                "backup": "CSV with job time, host, result and any deletion or retention change"},
        "why": {"exfil": "an exfiltration or command-and-control step: the network logs show where data went "
                         "and how much",
                "ioc": "the story names external addresses: only the network logs show which other hosts "
                       "reached them",
                "account": "a new, rare or changed account: the identity logs show who created or changed it, "
                           "from where, and what it signed in to",
                "remote": "remote access or a logon from outside: the VPN and firewall logs show where the "
                          "session came from",
                "mail": "the way in looks like e-mail (an office or mail program, a phishing technique or an "
                        "e-mail indicator): the mail logs show the message, its sender and who else got it",
                "cloud": "cloud storage or cloud tooling in the story: the cloud audit log shows what was "
                         "accessed or uploaded",
                "impact": "destructive activity: the backup logs show whether backups were touched and which "
                          "copy is the last good one",
                "no_client": "we have no direct access to these computers, so we need this from you",
                "dc": "the domain controller {host} is a case host: its Security log shows who created or "
                      "changed the accounts, and their logons",
                "deep": "no event-log sweep was collected on {host}: the story there rests on a quick triage",
                "dns_local": "the story names external addresses: the computers' own DNS logs show which of "
                             "them looked those names up",
                "memory": "injection or command-and-control on {host} and the case has no memory image"},
        "step": "step \"{title}\" ({tactic}) on {hosts}",
        "request": "Please export the {src} for {start} to {end} UTC{scope}, as {fmt}.",
        "hosts": " covering the hosts {x}", "accounts": " for the accounts {x}",
        "traffic": " for traffic to {x}", "mention": " mentioning {x}",
        "and": " and ", "partial": "the attached {name} covers only {first} to {last}",
        "have_file": "{src}: attached {name}", "have_run": "{what} already in the case",
        "have_art": "{artifact} already collected on {host}",
        "what_collect": "Collect {artifact} from {hosts}", "what_memory": "Acquire a memory image of {hosts}",
        "memory_page": "Volatile Memory page (acquire while the host still runs)",
        "no_index": "Velociraptor could not be asked what each host already has: deeper collections are "
                    "not proposed ({err})",
        "md_title": "## Missing evidence", "md_ext": "### Ask the organisation",
        "md_sys": "### The system can collect", "md_have": "### Already in the case",
        "md_none": "_Nothing missing for the stories as they are now._",
        "q_why": "Why it matters: {why}",
        # a soft, polite suggestion (not a formal request): a source the case hints at but that
        # we have not asked for and do not already have -- "if you happen to have this, it helps".
        "suggest": "You may also have {src} — if your organisation keeps it, sending it would help us confirm what happened.",
    },
    "he": {
        "src": {"proxy": "לוג הפרוקסי / שער האינטרנט המאובטח (SWG)", "dns": "לוג שאילתות ה-DNS",
                "firewall": "לוג חומת האש ההיקפית (Firewall)", "vpn": "לוג ה-VPN / שער הגישה מרחוק",
                "idp": "לוג ההתחברויות והביקורת של ספק הזהויות (Entra ID / Okta / Active Directory)",
                "mail": "מעקב ההודעות (message trace) של שער הדואר ולוג הביקורת של תיבות הדואר",
                "cloud": "לוג הביקורת של הענן (AWS CloudTrail / Microsoft 365 unified audit log)",
                "edr": "ההתראות והטלמטריה מקונסולת ה-EDR", "backup": "לוג המשימות והביקורת של מערכת הגיבוי"},
        "fmt": {"proxy": "CSV או JSON עם זמן, מחשב/IP מקור, משתמש, URL, דומיין, פעולה ונפח",
                "dns": "CSV או JSON עם זמן, IP הלקוח, שם השאילתה והתשובה",
                "firewall": "CSV, CEF או syslog עם זמן, IP ופורט מקור ויעד, פעולה ונפח",
                "vpn": "CSV או syslog עם זמן, חשבון, IP מקור, IP שהוקצה ותחילת וסיום החיבור",
                "idp": "CSV או JSON של התחברויות ושינויים בספרייה (יצירת חשבון, חברות בקבוצה, איפוס סיסמה או MFA)",
                "mail": "CSV (זמן, שולח, נמען, נושא, שמות ו-hash של קבצים מצורפים, החלטת הסינון) ולוג הביקורת "
                        "של תיבות הדואר כ-CSV או JSON",
                "cloud": "JSON כפי שהקונסולה מייצאת",
                "edr": "CSV או JSON של התראות ואירועי תהליכים, קבצים ורשת",
                "backup": "CSV עם זמן המשימה, המחשב, התוצאה וכל מחיקה או שינוי במדיניות השמירה"},
        "why": {"exfil": "נראה שמידע יצא מהארגון, או שמישהו שלט במחשב מבחוץ: לוגי הרשת יראו לאן ובאיזו כמות",
                "ioc": "ראינו פנייה לכתובות חיצוניות: רק לוגי הרשת יראו אילו מחשבים נוספים פנו אליהן",
                "account": "נוצר או שונה חשבון: לוגי ההתחברות יראו מי עשה את זה, מאיפה, ולאן החשבון התחבר",
                "remote": "הייתה התחברות מרחוק: לוגי ה-VPN וחומת האש יראו מאיפה היא הגיעה",
                "mail": "נראה שהחדירה הגיעה בדואר (תוכנת Office או דואר, טכניקת פישינג או מזהה דואר): לוגי הדואר "
                        "יראו את ההודעה, השולח ומי עוד קיבל אותה",
                "cloud": "היה שימוש באחסון ענן: לוג הענן יראה מה הועלה או נקרא",
                "impact": "הייתה פעילות הרסנית: לוגי הגיבוי יראו אם נגעו בגיבויים ומה הגיבוי התקין האחרון",
                "no_client": "אין לנו גישה ישירה למחשבים האלה, ולכן נצטרך את המידע מכם",
                "dc": "בקר התחום {host} הוא מחשב בתיק: לוג ה-Security שלו יראה מי יצר או שינה את החשבונות "
                      "ואת ההתחברויות שלהם",
                "deep": "לא נאספו לוגי אירועים מ-{host}: הסיפור שם נשען על איסוף מהיר בלבד",
                "dns_local": "הסיפור מזכיר כתובות חיצוניות: יומני ה-DNS של המחשבים עצמם יראו מי מהם פנה אליהן",
                "memory": "הזרקה או שליטה ובקרה ב-{host} ואין בתיק תמונת זיכרון"},
        "step": "השלב \"{title}\" ({tactic}) ב-{hosts}",
        "request": "נא לייצא את {src} מ-{start} עד {end} (שעון UTC){scope}. פורמט: {fmt}.",
        "hosts": " עבור המחשבים {x}", "accounts": " עבור החשבונות {x}",
        "traffic": " עבור תעבורה אל {x}", "mention": " שמזכירים את {x}",
        "and": " ו-", "partial": "הקובץ המצורף {name} מכסה רק את {first} עד {last}",
        "have_file": "{src}: מצורף {name}", "have_run": "{what} כבר בתיק",
        "have_art": "{artifact} כבר נאסף מ-{host}",
        "what_collect": "איסוף {artifact} מ-{hosts}", "what_memory": "רכישת תמונת זיכרון של {hosts}",
        "memory_page": "דף Volatile Memory (לרכוש כל עוד המחשב פועל)",
        "no_index": "לא ניתן היה לשאול את Velociraptor מה כבר נאסף מכל מחשב: לא מוצעים איסופים נוספים ({err})",
        "md_title": "## ראיות חסרות", "md_ext": "### לבקש מהארגון",
        "md_sys": "### המערכת יכולה לאסוף", "md_have": "### כבר בתיק",
        "md_none": "_לא חסר דבר לסיפורים כפי שהם עכשיו._",
        "q_why": "למה זה חשוב: {why}",
        "suggest": "ייתכן שיש לכם גם {src} — אם הארגון שלכם שומר את זה, שליחתו תעזור לנו להבין מה קרה.",
    },
}

# source -> (data types of External data that ARE it, words in a file's name or description
# that say it is). A SIEM export may hold anything, so only its name can say what it is.
_HAVE = {"proxy": ({"proxy"}, r"proxy|web gateway|\bswg\b|casb"),
         "dns": (set(), r"\bdns\b|resolver"),
         "firewall": ({"firewall"}, r"firewall|\bfw\b|netflow"),
         "vpn": (set(), r"\bvpn\b|remote.?access"),
         "idp": ({"idp"}, r"sign.?ins?\b|entra|okta|active directory|identity|\bidp\b"),
         "mail": (set(), r"mail|smtp|message.?trace|mailbox"),
         "cloud": ({"cloud"}, r"cloudtrail|unified audit|cloud audit|activity log"),
         "edr": ({"edr"}, r"\bedr\b"),
         "backup": (set(), r"backup")}
# which indicator kinds each request names
_KINDS = {"proxy": ("domain", "url", "ip"), "dns": ("domain",), "firewall": ("ip",), "vpn": ("ip",),
          "idp": ("ip",), "mail": ("email", "domain", "hash"), "cloud": ("ip",),
          "edr": ("hash", "domain", "ip"), "backup": ()}
_NETWORK = {"proxy", "dns", "firewall", "vpn"}

# --- what makes a step need a source (tactics, ATT&CK ids, generic words) ----------------
_T = lambda f, *ids: any(str(m).upper().split(".")[0] in ids or str(m).upper() in ids for m in f)  # noqa: E731
_ACCOUNT_WORDS = re.compile(r"(?i)\b(new user|user (created|added)|account (created|added|changed|enabled)|"
                            r"added to .*group|group membership|password reset|privilege)")
_REMOTE_WORDS = re.compile(r"(?i)\b(rdp|remote desktop|vpn|external remote|remote logon|logon from|"
                           r"terminal services)\b")
_MAIL_WORDS = re.compile(r"(?i)\b(phish\w*|attachment|e-?mail|macro|mail)\b")
_OFFICE_PROC = re.compile(r"(?i)\b(winword|excel|powerpnt|outlook|onenote|thunderbird|mspub)\.exe\b")
_CLOUD_WORDS = re.compile(r"(?i)\b(bucket|blob|storage account|azcopy|s3|tenant|cloud account|cloudtrail|"
                          r"entra|azure ad|sharepoint|onedrive for business)\b")
_INJECT_WORDS = re.compile(r"(?i)\b(inject\w*|malfind|hollow\w*|reflective|shellcode|beacon\w*)\b")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$")
_PREFIX = re.compile(r"^(?:ioc:)?(?:domain|ip|url|hash|email|sha256|md5|sha1):")
_INTERNAL_TLD = (".local", ".lan", ".internal", ".corp", ".home", ".localdomain", ".intra", ".ad")
_EVTX = re.compile(r"(?i)hayabusa|evtx|eventlogs")              # an event-log sweep of some kind
_SEC_LOG = re.compile(r"(?i)evtxhunter|^windows\.eventlogs\.evtx(/|$)")
# account management, logon and Kerberos events: who made or changed an account, and its use
# The computers' own DNS lookups (the DNS client log and Sysmon's DNS events), read by
# Velociraptor: a request to the organisation for its DNS log is only for hosts it cannot reach.
_DNS_GLOB = (r"%SystemRoot%\System32\Winevt\Logs\{Microsoft-Windows-DNS-Client%4Operational,"
             r"Microsoft-Windows-Sysmon%4Operational}.evtx")
_DC_IDS = "^(4720|4722|4723|4724|4725|4726|4728|4732|4738|4740|4756|4767|4781|4624|4625|4648|4768|4769|4771|4776)$"
COLLECT_HOSTS_MAX = 10                                          # rawdata.COLLECT_HOSTS_MAX


def _lang(language) -> dict:
    return TEXT.get(str(language or "en").lower()[:2], TEXT["en"])


def _join(xs, t) -> str:
    xs = list(xs)
    return t["and"].join([", ".join(xs[:-1]), xs[-1]]) if len(xs) > 1 else "".join(xs)


def _fmt(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M")


def _iso(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _indicator(v, hosts) -> tuple | None:
    """(kind, value) for an external indicator; None for an internal name or a non-indicator."""
    s = _PREFIX.sub("", str(v or "").strip())
    if not s or "\\" in s:
        return None
    if _EMAIL.match(s):
        return "email", s.lower()
    if re.match(r"(?i)^[a-z][a-z0-9+.-]{1,10}://", s):
        return "url", s
    k = keys.classify_indicator(s)
    if k == "domain" and (s.lower().endswith(_INTERNAL_TLD) or s.lower().split(".")[0] in hosts):
        return None                      # a case host's own FQDN or an AD domain is not an external address
    return (k, s.lower()) if k else None


# --- the case's inputs (each read never fails the whole answer) ------------------------
def _store():
    from . import store
    return store


def _attached(d) -> list:
    """External-data log files of the case, with their parse run's first/last time."""
    from . import case_files
    items = [x for x in case_files.listing(d) if x.get("data_type") not in ("", "notes", case_files.VELOCIRAPTOR)]
    try:
        return case_files.with_log_status(items)
    except Exception:                                    # noqa: BLE001 -- no run store: times unknown
        return items


def _run_types(case_id) -> set:
    try:
        return {r.get("automation_type") for r in _store()._ws().get_automation_runs_by_case(case_id) or []}
    except Exception:                                    # noqa: BLE001
        return set()


def _collected(case_id):
    """({host label lower: {artifact}}, None) or (None, error) when Velociraptor cannot say."""
    try:
        from . import rawdata
        entries, _labels, _g = rawdata._index(case_id)
    except Exception as e:                               # noqa: BLE001
        return None, f"{type(e).__name__}: {e}"[:200]
    out: dict = {}
    for e in entries:
        out.setdefault(keys.norm_host(e["host"]), set()).add(e["artifact"])
    return out, None


def _hosts(g) -> dict:
    """{label: {"client": bool, "dc": bool}} for every case host."""
    from . import rawdata, render
    try:
        roles = render.host_roles(g)
    except Exception:                                    # noqa: BLE001
        roles = {}
    out = {}
    for a in g.entities.values():
        if a.type == "asset":
            role = str((a.attrs or {}).get("role") or roles.get(a.id, {}).get("role") or "")
            out[render._host_label(g, a.id)] = {"client": bool(rawdata._cid_of(g, a.id)),
                                                "dc": "domain controller" in role.lower()}
    return out


# --- the rules ---------------------------------------------------------------------------
def _needs(step, findings, ents, story_ev, hostnames) -> tuple:
    """({(source, reason)}, {kind: {indicator}}, memory image worth it?) for one story step."""
    fs = [findings[i] for i in step.get("finding_ids") or [] if i in findings]
    mitre = [m for f in fs for m in (f.mitre or [])]
    words = " ".join([step.get("title") or "", step.get("rule") or ""] + [f.title or "" for f in fs])
    eids = {e for f in fs for e in (f.entity_ids or [])}
    inds: dict = {}
    for v in list(eids) + list(step.get("rare") or []) + list(step.get("new") or []) + list(story_ev):
        k = _indicator(v.split(":", 2)[-1] if str(v).startswith("ioc:") else v, hostnames)
        if k:
            inds.setdefault(k[0], set()).add(k[1])
    tactic = step.get("tactic") or ""
    need = set()
    if tactic in ("Exfiltration", "Command & Control"):
        need |= {("proxy", "exfil"), ("dns", "exfil"), ("firewall", "exfil")}
    if inds.get("domain") or inds.get("url"):
        need |= {("proxy", "ioc"), ("dns", "ioc")}
    if inds.get("ip"):
        need |= {("firewall", "ioc"), ("proxy", "ioc")}
    accs = {a.lower() for a in step.get("accounts") or []}
    odd = {str(x).lower() for x in list(step.get("rare") or []) + list(step.get("new") or [])}
    odd_acc = accs & {_PREFIX.sub("", x).split(":")[-1] for x in odd}
    if accs and (odd_acc or _T(mitre, "T1136", "T1098", "T1531", "T1556", "T1484") or _ACCOUNT_WORDS.search(words)):
        need.add(("idp", "account"))
    if _T(mitre, "T1133") or "T1021.001" in mitre or _REMOTE_WORDS.search(words) \
            or (inds.get("ip") and tactic in ("Lateral Movement", "Initial Access")):
        need |= {("vpn", "remote"), ("firewall", "remote")}
    procs = " ".join(ents[e].label or "" for e in eids if e in ents and ents[e].type == "process")
    if _T(mitre, "T1566") or _MAIL_WORDS.search(words) or _OFFICE_PROC.search(procs + " " + words) or inds.get("email"):
        need.add(("mail", "mail"))
    # The organisation's OWN cloud only (its accounts, storage, tenant). An upload to an outside
    # storage service (T1567.002, rclone) is asked of the network logs above: the cloud audit
    # log was requested for a case with no cloud in it at all (QA, 2026-12-20).
    if _T(mitre, "T1537", "T1530", "T1526", "T1580") or "T1078.004" in mitre or _CLOUD_WORDS.search(words):
        need.add(("cloud", "cloud"))
    if tactic == "Impact" or _T(mitre, "T1486", "T1490", "T1485"):
        need.add(("backup", "impact"))
    return need, inds, tactic == "Command & Control" or bool(_INJECT_WORDS.search(words)) or _T(mitre, "T1055")


def _covers(item, lo, hi) -> tuple:
    """(covers?, partial note args): an attached file whose parsed times span the window."""
    L = item.get("log") or {}
    a, b = keys.to_utc_dt(L.get("first_ts")), keys.to_utc_dt(L.get("last_ts"))
    if a is None or b is None:
        return True, None              # still parsing or times unknown: do not ask twice
    return (a <= lo and b >= hi), {"name": item["name"], "first": _fmt(a), "last": _fmt(b)}


def build(stories, g, files, collected, run_types, language="en", index_error=None) -> dict:
    """The gaps for a story payload and a graph: pure, so tests feed it by hand."""
    t = _lang(language)
    findings = {f.id: f for f in g.findings}
    hosts = _hosts(g)
    hostnames = {keys.norm_host(h).split(".")[0] for h in hosts}
    ext: dict = {}            # source -> merged gap
    sys_: dict = {}           # (kind, artifact) -> merged proposal
    have, notes = [], []
    have_srcs: set = set()    # sources already covered -> never also a soft suggestion
    if index_error:
        notes.append(t["no_index"].format(err=index_error))

    def add(bucket, key, step, reason, where, hs=(), accounts=(), inds=None):
        lo, hi = keys.to_utc_dt(step.get("start")), keys.to_utc_dt(step.get("end") or step.get("start"))
        x = bucket.setdefault(key, {"why": {}, "hosts": set(), "accounts": set(), "inds": {}, "lo": None, "hi": None,
                                    "story": False})
        if step.get("_story") and not x["story"]:
            # The window follows the attack stories: a lead outside them (a 2023 tool on
            # disk) stretched a request to "2023-10-29 to 2027-06-06" (QA, 2026-12-20).
            # Leads (after the stories in the loop below) shape only a log no story needs.
            x.update(story=True, lo=None, hi=None)
        if x["story"] and not step.get("_story"):
            return                             # nor do its hosts belong in a story's request
        ws = x["why"].setdefault(reason, [])       # one reason, every step that raises it
        if where not in ws:
            ws.append(where)
        x["hosts"] |= set(hs)
        x["accounts"] |= set(accounts)
        for k, vs in (inds or {}).items():
            x["inds"].setdefault(k, set()).update(vs)
        x["lo"] = min(filter(None, (x["lo"], lo)), default=None)
        x["hi"] = max(filter(None, (x["hi"], hi)), default=None)

    steps = [({**s, "_story": True}, st.get("evidence") or []) for st in stories.get("stories") or []
             for s in st.get("steps") or []]
    steps += [(s, []) for s in stories.get("leads") or [] if s.get("severity") in ("high", "critical")]
    for s, ev in steps:
        shosts = [h for h in s.get("hosts") or [] if not h.startswith("+")]
        ev_vals = [v.strip() for e in ev for v in re.sub(r"^shares\s+", "", str(e)).split(",")]
        need, inds, memory = _needs(s, findings, g.entities, ev_vals, hostnames)
        where = t["step"].format(title=s.get("title") or s.get("rule") or "?", tactic=s.get("tactic") or "?",
                                 hosts=", ".join(shosts) or "?")
        for src, reason in sorted(need):
            reach = [h for h in shosts if h in hosts and hosts[h]["client"]]
            if src == "dns" and reach:
                # "things we can reach in Velociraptor we don't ask for" (QA, 2026-12-20)
                add(sys_, ("dns", "Windows.EventLogs.EvtxHunter", ""), s, t["why"]["dns_local"], where, reach,
                    inds={"domain": inds.get("domain") or set()})
                if len(reach) == len(shosts):
                    continue
                shosts_ext = [h for h in shosts if h not in reach]
                add(ext, src, s, t["why"][reason], where, shosts_ext, s.get("accounts") or [], inds)
                continue
            dcs = [h for h in hosts if hosts[h]["dc"] and hosts[h]["client"]]
            if src == "idp" and dcs:
                for dc in dcs:
                    add(sys_, ("dc", "Windows.EventLogs.EvtxHunter", dc), s,
                        t["why"]["dc"].format(host=dc), where, [dc], s.get("accounts") or [])
                continue
            add(ext, src, s, t["why"][reason], where, shosts, s.get("accounts") or [], inds)
        if no_client := [h for h in shosts if h in hosts and not hosts[h]["client"]]:
            add(ext, "edr", s, t["why"]["no_client"], where, no_client, s.get("accounts") or [], inds)
        for h in shosts:
            if h in hosts and hosts[h]["client"] and collected is not None:
                add(sys_, ("deep", "Windows.Hayabusa.Rules", ""), s, t["why"]["deep"].format(host=h), where, [h])
            if memory and h in hosts and hosts[h]["client"]:
                add(sys_, ("memory", "", ""), s, t["why"]["memory"].format(host=h), where, [h])

    external = []
    for src, x in sorted(ext.items()):
        types, words = _HAVE[src]
        if src == "cloud" and run_types & {"aws_scan", "azure_scan"}:
            have.append(t["have_run"].format(what=", ".join(sorted(run_types & {"aws_scan", "azure_scan"}))))
            have_srcs.add(src)
            continue
        partial = None
        cover = [f for f in files if f.get("data_type") in types
                 or re.search(words, " ".join((f.get("name") or "", f.get("description") or "",
                                               f.get("file_name") or "")), re.I)]
        if cover and x["lo"]:
            res = [(f, *_covers(f, x["lo"], x["hi"])) for f in cover]
            full = [f for f, ok, _ in res if ok]
            if full:
                have.append(t["have_file"].format(src=t["src"][src], name=full[0]["name"]))
                have_srcs.add(src)
                continue
            partial = t["partial"].format(**res[0][2])
        elif cover:                    # no time in the story to compare: the file is the answer
            have.append(t["have_file"].format(src=t["src"][src], name=cover[0]["name"]))
            have_srcs.add(src)
            continue
        external.append(_ext_gap(src, x, t, partial))

    system = []
    for (kind, art, host), x in sorted(sys_.items()):
        hs = sorted(x["hosts"])
        if kind == "memory":
            if "memory" in run_types:
                have.append(t["have_run"].format(what="memory"))
                continue
            # One memory card per host (containment_collect_memory: the Volatile Memory
            # pipeline, the whole image). It said "manual" while the card existed, and the
            # chat was told to use collect_artifact, which cuts a dump short (audit 2026-12-20).
            for h in hs[:COLLECT_HOSTS_MAX]:
                system.append({"id": f"sys:memory:{h}", "what": t["what_memory"].format(hosts=h),
                               "how": {"action": "containment_collect_memory", "args": {"host": h}},
                               "why": _why(x, [h]) or _why(x)})
            continue
        got = {h: (collected or {}).get(keys.norm_host(h), set()) for h in hs}
        # a DNS read is never "already collected": an earlier EvtxHunter read other logs
        pat = {"dc": _SEC_LOG, "dns": None}.get(kind, _EVTX)
        done = [h for h in hs if pat and any(pat.search(a) for a in got[h])]
        for h in done:
            have.append(t["have_art"].format(artifact=next(a for a in sorted(got[h]) if pat.search(a)), host=h))
        hs = [h for h in hs if h not in done][:COLLECT_HOSTS_MAX]
        if not hs:
            continue
        lo, hi = _window(x)
        params = {}
        if kind == "dns":
            doms = sorted(x["inds"].get("domain") or ())
            if not doms:
                continue
            params = {"EvtxGlob": _DNS_GLOB, "IocRegex": "(?i)(" + "|".join(re.escape(v) for v in doms[:20]) + ")"}
            if lo:
                params.update(DateAfter=_iso(lo), DateBefore=_iso(hi))
        elif kind == "dc":
            params = {"EvtxGlob": r"%SystemRoot%\System32\Winevt\Logs\Security.evtx", "IdRegex": _DC_IDS}
            names = sorted({a.rsplit("\\", 1)[-1] for a in x["accounts"]})
            if names:
                params["IocRegex"] = "(?i)(" + "|".join(re.escape(n) for n in names) + ")"
            if lo:
                params.update(DateAfter=_iso(lo), DateBefore=_iso(hi))
        why = _why(x, hs if kind == "deep" else None)
        system.append({"id": f"sys:{kind}:{art}" + (f":{host}" if host else ""),
                       "what": t["what_collect"].format(artifact=art, hosts=", ".join(hs)),
                       "how": {"action": "collect_artifact",
                               "args": {"artifact": art, "hosts": hs, "parameters": params, "minutes": 60}},
                       "why": why})
    out = {"external": external, "system": system, "have": sorted(set(have)), "notes": notes,
           "suggested": _suggested(g, run_types, {x["source"] for x in external}, have_srcs),
           "language": "he" if t is TEXT["he"] else "en"}
    out["markdown"] = _markdown(out, t)
    return out


# Soft suggestions: sources the WHOLE case hints at (not only a story step), that we have NOT
# turned into a formal request and do NOT already have. Deterministic, case-wide, generic --
# the gentle "if you also have Entra/AWS/mail logs, they'd help" the story-step rules miss when
# the signal is there but carries no story-step tactic.
# identity-provider provenance: the data plainly came from / names a cloud identity (the
# user's "we saw authentication from Entra"); kept narrow so a plain logon is not a signal.
_IDP_KEY = re.compile(r"(?i)\bentra\b|azure ad|\bazuread\b|\bokta\b")
_IMPACT_KEY = re.compile(r"(?i)ransom|encrypt|vssadmin|shadow copy|\bbackup\b|wiper")


def _suggested(g, run_types, external_srcs, have_srcs) -> list:
    text = " ".join((f.title or "") + " " + (getattr(f, "rule", "") or "") for f in g.findings)
    mitre = [m for f in g.findings for m in (f.mitre or [])]
    sig = set()
    if _CLOUD_WORDS.search(text) or _T(mitre, "T1537", "T1530", "T1526", "T1580") or "T1078.004" in mitre:
        sig.add("cloud")
    if _ACCOUNT_WORDS.search(text) or _IDP_KEY.search(text) \
            or _T(mitre, "T1136", "T1098", "T1556", "T1484", "T1531"):
        sig.add("idp")
    if _MAIL_WORDS.search(text) or _OFFICE_PROC.search(text) or _T(mitre, "T1566"):
        sig.add("mail")
    if _REMOTE_WORDS.search(text) or _T(mitre, "T1133") or "T1021.001" in mitre:
        sig.add("vpn")
    if _IMPACT_KEY.search(text) or _T(mitre, "T1486", "T1490", "T1485"):
        sig.add("backup")
    # a cloud scan already in the case means we HAVE the cloud audit log -> never suggest it
    had = set(have_srcs) | ({"cloud"} if run_types & {"aws_scan", "azure_scan"} else set())
    return sorted(s for s in sig if s not in external_srcs and s not in had)


def _why(x, hosts=None) -> str:
    """Each reason once, with the first steps that raise it (hosts: only reasons naming them)."""
    out = []
    for reason, wheres in x["why"].items():
        if hosts is None or any(h in reason for h in hosts):
            out.append(reason + " — " + "; ".join(wheres[:3]) + (f" (+{len(wheres) - 3})" if len(wheres) > 3 else ""))
    return " | ".join(out[:3])


def _window(x) -> tuple:
    """The request window: the day the evidence starts to the hour after it ends -- an
    export by whole day and hour is what a console offers, and the margin catches set-up
    and clean-up around what the case saw."""
    lo, hi = x["lo"], x["hi"]
    if lo is None:
        return None, None
    return lo.replace(hour=0, minute=0, second=0, microsecond=0), \
        (hi.replace(minute=0, second=0, microsecond=0) + timedelta(hours=2 if hi.minute or hi.second else 1))


def _ext_gap(src, x, t, partial) -> dict:
    lo, hi = _window(x)
    inds = sorted({v for k in _KINDS[src] for v in x["inds"].get(k, ())})
    hosts, accounts = sorted(x["hosts"]), sorted(x["accounts"])
    scope = ""
    if inds:
        scope += (t["traffic"] if src in _NETWORK else t["mention"]).format(x=_join(inds[:10], t))
    if accounts and (src in ("idp", "vpn", "mail", "cloud", "edr") or not inds):
        scope += t["accounts"].format(x=_join(accounts[:10], t))
    if hosts and (src in ("edr", "backup") or not (inds or accounts)):
        scope += t["hosts"].format(x=_join(hosts[:10], t))
    return {"id": f"ext:{src}", "source": src, "label": t["src"][src],
            "why": _why(x) + (f"; {partial}" if partial else ""),
            # the reason alone, for a reader outside the security team (the questionnaire):
            # the step list behind it read as a wall of rule names (QA, 2026-12-20)
            "reason": "; ".join(list(x["why"])[:2]),
            "window": {"start": lo and _iso(lo), "end": hi and _iso(hi)},
            "hosts": hosts, "accounts": accounts, "indicators": inds, "format_hint": t["fmt"][src],
            "request_text": t["request"].format(src=t["src"][src], start=_fmt(lo) if lo else "?",
                                                end=_fmt(hi) if hi else "?", scope=scope, fmt=t["fmt"][src])}


def _markdown(r, t) -> str:
    lines = [t["md_title"], ""]
    if not (r["external"] or r["system"]):
        lines.append(t["md_none"])
    if r["external"]:
        lines += [t["md_ext"], ""] + [f"- {x['request_text']}\n  - _{x['why']}_" for x in r["external"]] + [""]
    if r["system"]:
        lines += [t["md_sys"], ""] + [f"- {x['what']}\n  - _{x['why']}_" for x in r["system"]] + [""]
    if r["have"]:
        lines += [t["md_have"], ""] + [f"- {h}" for h in r["have"]] + [""]
    lines += [f"_{n}_" for n in r["notes"]]
    return "\n".join(lines).rstrip() + "\n"


def gaps(case_id, d=None, g=None, language="en", stories=None) -> dict:
    """What is missing for this case's stories, what the system can collect itself and what
    to ask the organisation for. `stories`: already computed by the caller (the
    questionnaire), so they are not built twice."""
    st = _store()
    d = d if d is not None else (st.get_case(case_id) or {})
    if stories is None:
        stories = st.case_stories(case_id, d, g)       # g=None: the store's cached stories
    g = g if g is not None else st.view_graph(case_id, d)
    collected, err = _collected(case_id)
    return build(stories, g, _attached(d), collected, _run_types(case_id), language, err)


def as_org_questions(result) -> list:
    """The external gaps as questionnaire items: the organisation answers with a file."""
    t = _lang(result.get("language"))
    # the page prints its own "Why we ask:", so the reason goes in bare; no row is
    # attached: a data request is answered with a file, never with a verdict
    return [{"id": x["id"], "text": x["request_text"], "why_it_matters": x.get("reason") or x["why"],
             "finding_ids": [], "host": "", "user": "", "answer_kind": "file"} for x in result.get("external") or []]


def as_org_suggestions(result) -> list:
    """The soft suggestions as plain polite lines for the page's own section (no input, no row)."""
    t = _lang(result.get("language"))
    return [{"source": s, "text": t["suggest"].format(src=t["src"][s])} for s in result.get("suggested") or []]


def _missing_data(case_id, a):
    r = gaps(case_id, language=(a or {}).get("language") or "en")
    r.pop("markdown", None)            # the chat writes its own answer; the list is enough
    return r


READ_TOOLS = {
    "missing_data": (_missing_data, '{} -> what evidence is missing, what the system can collect itself and what '
                                    'to ask the organisation for, with exact windows and indicators '
                                    '(optional {"language":"he"} for Hebrew request texts)'),
}
