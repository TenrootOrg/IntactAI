"""Agentic investigation loop (#1): the model INVESTIGATES a case by calling
retrieval tools over the fused graph + raw evidence, instead of recalling from one
frozen payload. Text-based ReAct protocol (the model emits a JSON tool call in its
text; we service it and feed the result back), so it works over the existing
single-shot transport — Codex / Claude / OpenAI — with no native tool-use API.

Bounded steps; every step is one _real_llm call, so this is ON-DEMAND (a "dig into
this" / verify action), NOT the default report path — keeps cost controlled. The
whole point: the model cannot fabricate a timestamp/host/hash it had to fetch.
"""
import json
import re

from . import store, render, keys
from . import severity as sev
from . import llm_sim
from services.data_anonymizer import SAFE_IPS, SYSTEM_ACCOUNTS

INVESTIGATE_SYSTEM = (
    "You are a senior DFIR analyst INVESTIGATING a correlated incident graph. You do "
    "NOT have the whole case in front of you — you PULL what you need with tools and "
    "GROUND every claim in what they return. Never assert a host, account, hash, time "
    "or event a tool did not show you.\n"
    "\n"
    "Respond with EXACTLY ONE JSON object, nothing else:\n"
    "  to use a tool -> {\"tool\":\"<name>\",\"args\":{...}}\n"
    "  when finished -> {\"final\":\"<answer as markdown, grounded in tool results>\"}\n"
    "\n"
    "Tools:\n"
    "  list_findings({\"limit\":N})      -> {total_findings,shown,findings:[{id,title,severity,hosts,ts,kind}]}.\n"
    "  search({\"query\":\"...\"})         -> {total_matches,shown,findings:[...]} ranked by relevance.\n"
    "  evidence({\"finding_id\":\"...\"})   -> {shown,total_rows,more_available,rows:[...]}; total_rows is the real count — when it exceeds `shown` you are reading a SAMPLE, so cite total_rows for how many, never the rows you saw.\n"
    "  clusters({})                    -> suspicious (host-cluster, time-window) hotspots.\n"
    "  pivot({\"value\":\"<account|host|process|ip>\",\"window\":{\"start\":\"...\",\"end\":\"...\"}}) "
    "-> raw EVENTS mentioning that value across the case (the classic investigative "
    "pivot; window optional, ISO times).\n"
    "  logs({\"query\":\"<ip|account|host|hash|words> OR <other words>\",\"window\":{\"start\":\"ISO\",\"end\":\"ISO\"},\"file\":\"<optional name>\"}) -> rows of the "
    "LOG DATA attached to the case (SIEM / firewall / EDR / IdP exports), including rows "
    "that are not in the graph, and the lines of INCIDENT NOTES (what the customer said: "
    "a chat, interview notes -- reported, not evidence); total_matches is the real count.\n"
    "\n"
    "When `shown` is less than `total_matches`/`total_findings` you are seeing a SAMPLE, not the whole set: never state the sampled count as the true count, and say so if the question turns on how many.\n"
    "Investigate efficiently: start from list_findings or clusters, drill into the "
    "decisive ones with evidence, then answer in 3-6 tool calls. In your final answer "
    "state confidence (HIGH/MODERATE/LOW) and keep OBSERVATION (a tool showed it) "
    "separate from INFERENCE (your reasoning).\n"
    "\n"
    "IF THE QUESTION ASSUMES SOMETHING THE EVIDENCE DOES NOT PROVE (e.g. it asks "
    "whether a tool was used FOR a purpose, and the evidence shows only that the tool "
    "ran): do NOT discard the facts you did establish. ALWAYS report the confirmed "
    "specifics first — the host, the time, the artifact, the exact command — then say "
    "plainly which part of the question the evidence does not support. Lowering your "
    "confidence is not a reason to omit a host or timestamp a tool showed you. An "
    "answer that drops established facts because one premise is unproven is a FAILED "
    "answer."
)

_MAX_TOOL_RESULT_CHARS = 6000
# Evidence-row cap for the chat/investigate tool. 1500 truncated exactly what the
# analyst drills for -- a full command line or -EncodedCommand blob -- so the model
# could not decode it. Matches the report's explicit-evidence budget; the model's
# large context absorbs it and the loop is bounded by max_steps.
_MAX_ROW_CHARS = 30000
# A model that answers with a {final} before calling any tool has looked at no
# evidence — nudge it back this many times, then FORCE one list_findings so the
# answer is at least grounded (never accept a 0-evidence give-up).
# Raw rows shown per evidence call. The call fetches one extra to detect that
# more exist, so the loop can never mistake the sample for the population.
_EVIDENCE_MAX_ROWS = 6
_MIN_STEP_NUDGES = 2


def _role_annot(label, g=None):
    """A6: append the hostname's role hint (domain controller / CA / config manager)
    so tier-zero priority SURVIVES masking — the identifier 'ALDC02' is pseudonymized
    to 'Hostname7', but '(domain controller)' is not an identifier and passes through,
    so the model still knows which hosts matter. Role is a naming HINT, not asserted."""
    r = next(((e.attrs or {}).get("role") for e in (g.entities.values() if g is not None else ())
              if e.type == "asset" and render._host_label(g, e.id) == label), None) \
        or render._host_role(label or "")
    return f"{label} ({r})" if r else label


# Words that carry no discriminating signal in a findings search. Kept small and
# domain-neutral so the tool does not encode any particular attack vocabulary.
_SEARCH_STOP = frozenset((
    "the", "a", "an", "of", "on", "via", "and", "or", "in", "to", "for", "by", "with",
    "any", "was", "is", "were", "that", "this", "from", "at", "as", "it", "its",
    "tool", "tools", "activity", "evidence", "attack", "used", "using", "seen",
    "occurred", "which", "what", "there", "were", "did", "does", "host", "hosts",
))


# A name with joiners -- a host "lt-018", an account "corp\\u0574", a technique "t1059.001",
# a date "2027-04-07" -- is ONE term. Split, "lt" was dropped as short and "018" matched
# WS-018 as well: 13 Mimikatz rows on WS-018 ranked above the one on LT-018, and the chat
# answered that LT-018 had none (evaluation, 2026-12-20).
_NAME_TERM = re.compile(r"[a-z0-9]+(?:[-_.\\][a-z0-9]+)+")


def fit_json(obj, limit) -> str:
    """`obj` as JSON of at most `limit` chars, by trimming its longest list -- wherever it is,
    a story's steps before the stories themselves -- and SAYING so. Cut as text, a 100-row
    Timeline answer reached the model as 60 rows of broken JSON with nothing saying more
    existed; trimmed at the top only, three long stories became none (evaluation, 2026-12-20)."""
    import copy
    txt = json.dumps(obj, default=str)
    if len(txt) <= limit or not isinstance(obj, dict):
        return txt[:limit]
    o, notes = copy.deepcopy(obj), {}

    def lists(x, path=""):
        if isinstance(x, dict):
            for k, v in x.items():
                yield from lists(v, f"{path}.{k}" if path else k)
        elif isinstance(x, list):
            if len(x) > 1:
                yield path, x
            for i, v in enumerate(x):
                yield from lists(v, f"{path}[{i}]")
    for _ in range(200):
        cands = list(lists(o))
        if not cands:
            break
        # the deepest lists first (a story's steps before the stories), the longest among them
        path, lst = max(cands, key=lambda pl: (pl[0].count("["), len(json.dumps(pl[1], default=str))))
        total = notes.get(path, (0, len(lst)))[1]
        del lst[max(1, len(lst) * 3 // 4):]
        notes[path] = (len(lst), total)
        o["cut_to_fit"] = "; ".join(f"{p}: {n} of {t} shown" for p, (n, t) in list(notes.items())[:8]) \
            + " -- the result was too long; narrow the query for the rest"
        txt = json.dumps(o, default=str)
        if len(txt) <= limit:
            return txt
    return txt[:limit]


def _query_terms(q):
    """Discriminating lowercase terms from a free-text query: joined names whole, then words."""
    ql = (q or "").lower()
    names = _NAME_TERM.findall(ql)
    words = [t for t in re.split(r"[^a-z0-9]+", _NAME_TERM.sub(" ", ql))
             if t and len(t) > 2 and t not in _SEARCH_STOP]
    return names + words


def _term_hit(t, hay):
    """Substring match with a light suffix trim, so 'clearing' reaches 'Cleared' and
    'deletion' reaches 'Deleted' without pulling in a stemmer dependency."""
    if t in hay:
        return True
    return (len(t) > 4 and t[:-1] in hay) or (len(t) > 5 and t[:-2] in hay)


def _tool(case_id, name, args):
    args = args or {}
    if name == "list_findings":
        g = store.view_graph(case_id)
        fs = sorted(g.findings, key=lambda f: -sev.rank(f.severity))
        lim = min(40, int(args.get("limit") or 20))
        rows = [{"id": f.id, "title": f.title, "severity": f.severity,
                 "hosts": [_role_annot(render._host_label(g, a), g)
                           for a in (f.asset_ids or [])][:6],
                 "ts": f.ts, "kind": f.kind} for f in fs[:lim]]
        # Report the TRUE total, not just what fits. Silent truncation made the model
        # state a truncated count as fact: with 42 hosts all showing cleared event
        # logs it answered "15 hosts" at MODERATE confidence, understating the
        # incident by 64%. Mirrors pivot's {total_matches, shown, ...} contract.
        return {"total_findings": len(fs), "shown": len(rows), "findings": rows}
    if name == "search":
        # Whole-phrase substring matching made this tool nearly useless: an analyst
        # phrasing ("log clearing", "kerberoasting rubeus") almost never appears
        # verbatim in a rule title ("Security Eventlog Cleared"). Measured on the
        # 41-scenario corpus, exact-phrase found the right finding in 3/15 realistic
        # queries; ranking by TOKEN OVERLAP finds it in 15/15 (top-5), 13/15 at rank 1,
        # while returning only ~2 of 37 findings per query, so nothing is flooded.
        # Generic: score = fraction of query terms present, ties broken by SEVERITY.
        q = str(args.get("query") or "")
        g = store.view_graph(case_id)
        terms = _query_terms(q)
        if not terms:
            return []
        scored = []
        for f in g.findings:
            # the row's hosts and time too: a title need not name its host
            hay = " ".join([f.title or "", f.summary or "", f.ts or ""]
                           + [render._host_label(g, a) for a in (f.asset_ids or [])[:6]]
                           + [str(g.entities[e].label or "") for e in (f.entity_ids or [])[:10]
                              if e in g.entities]).lower()
            n = sum(1 for t in terms if _term_hit(t, hay))
            if n:
                scored.append((n / len(terms), sev.rank(f.severity), f))
        scored.sort(key=lambda x: (-x[0], -x[1]))
        rows = [{"id": f.id, "title": f.title, "severity": f.severity, "ts": f.ts,
                 "hosts": [_role_annot(render._host_label(g, a), g)
                           for a in (f.asset_ids or [])][:6]}
                for _, _, f in scored[:15]]
        return {"total_matches": len(scored), "shown": len(rows), "findings": rows}
    if name == "evidence":
        # Ask for one more than we show, purely to detect that more exist. Returning
        # a bare capped list made the loop count the SAMPLE as the population: a
        # finding backed by 50 raw rows was answered "6 separate Rclone exfiltration
        # events" at HIGH confidence, quoting the six timestamps as proof.
        fid = args.get("finding_id")
        rows = store.get_evidence_rows(case_id, fid, max_rows=_EVIDENCE_MAX_ROWS)
        # The finding's evidence LOCATORS give the exact population for free — no
        # extra raw-file I/O — so report the real total rather than a "6 or more"
        # lower bound the model would have to hedge around.
        g = store.view_graph(case_id)
        f = next((x for x in g.findings if x.id == fid), None)
        total = len(f.evidence or []) if f else len(rows)
        return {"shown": len(rows),
                "total_rows": total,
                "more_available": total > len(rows),
                "rows": [{"artifact": r["artifact"],
                          "row": json.dumps(r["row"], default=str)[:_MAX_ROW_CHARS]}
                         for r in rows]}
    if name == "pivot":
        # The classic investigative move: every raw event that mentions a value
        # (account, host, process, ip), optionally inside a time window. Grounded
        # straight from the graph's event entities — nothing fetched can be invented.
        val = str(args.get("value") or "").strip().lower()
        if not val:
            return {"error": "pivot needs a value"}
        g = store.view_graph(case_id)
        win = args.get("window") or {}
        lo = keys.to_utc_dt(win.get("start")) if win.get("start") else None
        hi = keys.to_utc_dt(win.get("end")) if win.get("end") else None
        _EV_KEYS = ("ev_user", "ev_proc", "ev_cmdline", "ev_tgtip", "ev_sha256")
        hits = []
        for e in g.entities.values():
            if e.type != "event":
                continue
            a = e.attrs or {}
            labels = [render._host_label(g, x) for x in (a.get("_assets") or [])]
            hay = " ".join(str(x) for x in
                           ([e.label] + labels + [a.get(k) for k in _EV_KEYS]) if x).lower()
            if val not in hay:
                continue
            t = keys.to_utc_dt(e.first_seen or e.last_seen)
            if (lo and t and t < lo) or (hi and t and t > hi):
                continue
            hits.append((t, {"ts": e.first_seen or e.last_seen,
                             "hosts": [_role_annot(x, g) for x in labels[:3]],
                             **{k: str(a[k])[:2000] for k in _EV_KEYS if a.get(k)}}))  # was 300: keep full cmd/path
        hits.sort(key=lambda x: (x[0] is None, x[0]))
        total = len(hits)
        rows = [h for _, h in hits[:15]]
        return {"total_matches": total, "shown": len(rows), "events": rows}
    if name == "logs":
        from . import external_logs
        win = args.get("window") or {}
        return external_logs.search(case_id, args.get("query"),
                                    keys.to_utc_dt(win.get("start")) if win.get("start") else None,
                                    keys.to_utc_dt(win.get("end")) if win.get("end") else None,
                                    limit=max(1, min(30, int(args.get("limit") or 30))), file=args.get("file"))
    if name == "clusters":
        # The SAME cards the page shows (scope_cards + the report's names), so
        # "cluster 3" in chat is card 3 on screen. It called zoom_targets with its
        # own arguments and could number and name them differently.
        d = store.get_case(case_id) or {}
        _alt, _why, cl, g = store.scope_cards(case_id, d)
        render.name_cards_from_report(cl, d.get("report_md") or "")
        if not cl:                      # a focused case shows no cards; chat still gets hotspots
            cl = render.zoom_targets(g, window=store.view_window(d),
                                     min_severity=d.get("min_severity") or "informational")
        return [{"n": c.get("n"), "name": c.get("name"), "title": c["title"],
                 "hosts": [_role_annot(lb, g) for lb in c["host_labels"]],
                 "window": c["window"], "finding_count": c["finding_count"],
                 "severity": c["severity"], "mitre": c["mitre"]} for c in cl]
    return {"error": f"unknown tool '{name}'"}


def _safe_tool(case_id, name, args):
    """_tool, but a crashing tool (a model-supplied bad arg — non-numeric limit,
    malformed pivot window — or a store/render failure) becomes an {"error":...}
    the model can recover from, NOT an exception that 500s the whole request."""
    try:
        return _tool(case_id, name, args)
    except Exception as e:  # noqa: BLE001
        return {"error": f"tool '{name}' failed: {type(e).__name__}: {e}"}


def _parse(raw):
    if not raw:
        return None
    try:
        return json.loads(raw.strip())
    except Exception:
        pass
    try:
        s = raw[raw.index("{"): raw.rindex("}") + 1]
        return json.loads(s)
    except Exception:
        return None


def _mask_for_case(d, graph, run_id):
    """Per-case opt-in DataAnonymizer, gated EXACTLY like the report/chat paths
    (store.py builds it the same way from d['masking']). None when masking is off
    or unavailable — every mask helper is a no-op on None.

    Honest limit: the mapping is graph-derived (_build_mask_mapping sweeps the whole
    graph incl. bounded evidence), so a stray identifier appearing ONLY inside a raw
    row is best-effort — the same standard the report's evidence lines accept."""
    mk = (d or {}).get("masking") or {}
    if not mk.get("enabled"):
        return None
    try:
        from services.data_anonymizer import DataAnonymizer
        mask = DataAnonymizer(custom_patterns=mk.get("patterns") or [])
        mask._ner = bool(mk.get("ner"))     # optional NER second pass (presidio_masker)
        mask._excluded_hosts = d.get("excluded_hosts")
        mask._row_names = dict(d.get("mask_names") or {})
        llm_sim._build_mask_mapping(graph, mask)
        llm_sim._log_mask_audit(run_id, mask)
        return mask
    except Exception:
        return None


def _revert_obj(o, mask):
    """Revert pseudonyms→originals in every STRING of a parsed structure. Never on
    serialized JSON: an original like 'DOMAIN\\user' substituted into a JSON string
    would inject an invalid escape and corrupt the parse."""
    if isinstance(o, str):
        return llm_sim._revert_mask(o, mask)
    if isinstance(o, dict):
        return {k: _revert_obj(v, mask) for k, v in o.items()}
    if isinstance(o, list):
        return [_revert_obj(v, mask) for v in o]
    return o


_MASK_ID_KEYS = {
    "computer": "host", "hostname": "host", "host": "host", "machine": "host",
    "dest_host": "host", "src_host": "host", "workstation": "host", "dnshostname": "host",
    "user": "user", "username": "user", "account": "user", "subjectusername": "user",
    "targetusername": "user", "ev_user": "user", "samaccountname": "user",
    "sourceip": "ip_int", "destinationip": "ip_int", "targetip": "ip_int",
    "ev_tgtip": "ip_int", "ipaddress": "ip_int", "srcip": "ip_int", "dstip": "ip_int",
}


# Raw rows (fusion/rawdata.py: any artifact, Timesketch) carry names under keys no list
# can know (Raddr.IP, computer_name, _host ...) and inside free text (a command line, an
# event message): matched by the key's ENDING, and by shape inside every string. Internal
# addresses only: an external address is an indicator the analyst needs to read.
_MASK_KEY_END = re.compile(r"(?i)(?:^|[_.])?(host|host_?name|computer|computer_?name|workstation|machine|machine_?name|device_?name)$"), \
    re.compile(r"(?i)(?:user|user_?name|account|account_?name)$"), \
    re.compile(r"(?i)(?:^|[_.])(?:src|dst|dest|source|destination|remote|local|client|r|l)?_?(?:ip|ipaddr|ipaddress|addr|address)$")
_PRIVATE_IP = re.compile(r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b")
# DOMAIN\user must start and end a token: any "word\word" was taken before, so a real
# report hid "Windows\System32", "procdump\x64" and the line break "r\n" as accounts and
# the model could not read the paths. The two real names those hits hid by accident, a
# profile folder and a UNC server, have their own patterns. A following "\n" may be a line
# break that nobody decoded, so it does not count as a longer path.
_DOMAIN_USER = re.compile(r"(?<![\\A-Za-z0-9._-])([A-Za-z][A-Za-z0-9._-]+)\\([A-Za-z0-9._$-]{1,64})"
                          r"(?![A-Za-z0-9._$-]|\\(?![nrt]))")
_PROFILE_DIR = re.compile(r"(?i)(?<![A-Za-z0-9])(?:Users|Documents and Settings)\\+"
                          r"([^\\/:*?\"'<>|\s]+(?: [^\\/:*?\"'<>|\s]+){0,2}(?=\\)|[^\\/:*?\"'<>|,;()\s]+)")
_NAME_VALUE = re.compile(r"(?i)(?<![A-Za-z0-9])(?:[a-z]?user|user_?name|account|account_?name|login|by)[=:]\s?\"?([A-Za-z][A-Za-z0-9._@$-]{1,63})")
_ROW_NAMES = 5000                                         # names that a case keeps
_NOT_A_DOMAIN = {"files", "windows", "system32", "syswow64", "users", "appdata", "programdata", "desktop",
                 "documents", "downloads", "temp", "authority", "service", "builtin", "hklm", "hkcu", "hku", "hkcr"}
_NOT_A_PROFILE = {"all users", "default user", "defaultuser0", "networkservice", "localservice"}
_BUILTIN_NAMES = {n.upper() for n in SYSTEM_ACCOUNTS} | {"ENTERPRISE ADMINS", "SCHEMA ADMINS", "AUTHENTICATED USERS"}
_BUILTIN_NAMES |= {n.split()[0] for n in _BUILTIN_NAMES}      # "ACME\\Domain Admins" in a text is read up to the space
_BUILTIN_OWNERS = ("nt authority\\", "nt service\\", "nt virtual machine\\", "window manager\\", "font driver host\\")
# JSON text that was cut and no longer parses: its "\\" is one backslash, its "\n" a line break.
_ESCAPED_TEXT = re.compile(r'\s*(?:\{"|\["|\[\{)|.*?(?:\\r\\n|\\n\\n)', re.S)
_ESCAPE = re.compile(r'\\(?:(\\)|["/nrtbf]|u[0-9A-Fa-f]{4})')


def _enrich_mask_from_result(mask, obj):
    """A8: register identifier-shaped VALUES found in a tool result (raw evidence /
    pivot rows) into the mask BEFORE it is applied — so a hostname/user/ip that lives
    ONLY in a raw row (never promoted to a graph entity, so absent from the
    graph-derived mapping) is still pseudonymized instead of leaking to the model.
    Best-effort; walks nested dicts/lists and parses stringified-JSON row blobs."""
    if not mask:
        return

    def reg(v, cat):
        v = (v or "").strip()
        if llm_sim._mask_noise(v) or v in SAFE_IPS or v.lower().startswith(_BUILTIN_OWNERS) or v[:1] == "(":
            return                                # "-", 127.0.0.1, SYSTEM, "(no account)": names nobody
        if v.rsplit("\\", 1)[-1].upper() in _BUILTIN_NAMES:
            return                                # "Domain Admins": which group it is, is the evidence
        if cat == "user" and v.endswith("$"):
            v, cat = v.rsplit("\\", 1)[-1][:-1], "host"      # a machine account is the machine
        # HOST.domain or DOMAIN\\user of a domain that the case knows: only the part that is new. As
        # one name it got a second pseudonym, and the model read one machine as two (2026-12-30).
        name, dom = (v.split(".", 1) + [""])[:2] if cat == "host" and not llm_sim._IPV4_RE.fullmatch(v) else \
            v.split("\\", 1)[::-1] if cat == "user" and v.count("\\") == 1 else (v, "")
        if dom and len(name) >= 3 and {dom.lower(), dom.lower().split(".", 1)[0]} & {k.lower() for k in mask.mapping}:
            v = name
            if llm_sim._mask_noise(v) or v.lower() in {k.lower() for k in mask.mapping}:
                return
        if v not in getattr(mask, "mapping", {}):
            try:
                mask._get_or_create_pseudo(v, cat)
                if len(names := mask.__dict__.setdefault("_row_names", {})) < _ROW_NAMES:
                    names[v] = cat
            except Exception:
                pass

    def walk(o, depth=0):
        if depth > 6:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                kl = str(k).lower()
                if isinstance(v, str):
                    if kl in _MASK_ID_KEYS:
                        reg(v, _MASK_ID_KEYS[kl])
                    elif _MASK_KEY_END[0].search(kl) and 0 < len(v) <= 255:
                        reg(v, "host")
                    elif _MASK_KEY_END[1].search(kl) and 0 < len(v) <= 128:
                        reg(v, "user")
                    elif _MASK_KEY_END[2].search(kl) and _PRIVATE_IP.fullmatch(v.strip()):
                        reg(v, "ip_int")
                    elif v[:1] == "{":                 # a stringified raw row (evidence())
                        try:
                            walk(json.loads(v), depth + 1)
                        except Exception:
                            pass
                    shapes(v)
                else:
                    walk(v, depth + 1)
        elif isinstance(o, list):
            for x in o:
                walk(x, depth + 1)
        elif isinstance(o, str):
            shapes(o)

    def shapes(v):
        """Names inside free text: a cut cell no longer parses as JSON, its text still does."""
        for ip in _PRIVATE_IP.findall(v):
            reg(ip, "ip_int")
        if _ESCAPED_TEXT.match(v):
            v = _ESCAPE.sub(lambda m: m.group(1) or " ", v)
        for dom, usr in _DOMAIN_USER.findall(v):
            usr = usr.rstrip(".")
            if usr and dom.lower() not in _NOT_A_DOMAIN and not dom.lower().startswith("hkey_") \
                    and usr.rsplit(".", 1)[-1].lower() not in llm_sim._FILE_EXT:
                reg(f"{dom}\\{usr}", "user")
        for name in _NAME_VALUE.findall(v):
            reg(name.rstrip("."), "user")
        for name in _PROFILE_DIR.findall(v):
            name = name.rstrip(".")
            if name[:1] not in "%$" and name.lower() not in _NOT_A_PROFILE:
                reg(name, "user")
        for host in llm_sim._UNC_RE.findall(v):
            if not llm_sim._IPV4_RE.fullmatch(host):
                reg(host, "host")

    try:
        walk(obj)
    except Exception:
        pass


def keep_row_names(case_id, mask):
    """The case keeps the names that only raw rows hold, so each later turn, helper and report uses the same list."""
    names = getattr(mask, "_row_names", None)
    try:
        if names and names != ((store.get_case(case_id) or {}).get("mask_names") or {}):
            store._merge_case_details(case_id, {"mask_names": dict(names)})
    except Exception as e:                                 # noqa: BLE001 -- the answer is ready; the Log says it
        store.log_case_event(case_id, "Masking · names of raw rows not saved", "warning", type(e).__name__)


def investigate(case_id, question, *, run_id=None, max_steps=6, log=None,
                use_mask=True, enable_pivot=True):
    """Run the bounded ReAct loop. Returns {answer, steps:[{tool,args}], truncated}.

    Masking (when the case has it enabled): the model sees ONLY pseudonyms — the
    question and every tool result are _apply_mask'ed before the send, tool ARGS
    come back in pseudonym space and are reverted before execution, and the final
    answer is reverted so the analyst reads real names. Same in-transit-only
    contract as generate_report/chat. `use_mask`/`enable_pivot` exist for the
    v1-vs-v2 eval harness; production callers leave them True."""
    _log = log or (lambda m, l="info": None)
    d = store.get_case(case_id)
    if not d:
        return {"answer": "case not found", "steps": []}
    mask = _mask_for_case(d, store.load_graph(case_id), run_id) if use_mask else None
    system = ((llm_sim._MASK_IDENTITY_LEGEND if mask else "") + INVESTIGATE_SYSTEM)
    from . import case_mode as _mode
    if _mode.of(d) == _mode.HUNT:                # a routine threat hunt, not an incident
        system = system + "\n\n" + _mode.HUNT_RULE
    if not enable_pivot:
        system = "\n".join(l for l in system.splitlines() if "pivot(" not in l)

    def _m(t):
        return llm_sim._apply_mask(t, mask)

    # What the analyst already decided (verdicts, dispositions, manual events,
    # people marked compromised) — the chat and report get it; the investigation
    # started blind to it.
    try:
        _ctx = llm_sim.analyst_context(d.get("dispositions") or None, d.get("timeline_validations") or None,
                                       d.get("manual_timeline_events") or None, store.view_graph(case_id, d),
                                       d.get("disposition_checklist") or None)
    except Exception:  # noqa: BLE001 — context is a help, never a blocker
        _ctx = {}
    _ctx_txt = ("ANALYST CONTEXT (the analyst's own decisions — take them as given):\n"
                + json.dumps(_ctx, default=str)[:12000] + "\n\n") if _ctx else ""
    convo = [_m(f"CASE: {case_id}\nQUESTION: {question}\n\n{_ctx_txt}"
                "Begin. Pull what you need with tools, then answer with a single "
                '{"final":"..."} object.')]
    steps = []
    nudges = 0

    def _ask():
        """One model turn. A transport failure (rejected key / no credit / timeout /
        CLI error) is caught and classified into LLMUnavailable — so investigate
        returns a clean operator message instead of an unhandled 500, matching the
        report/chat paths (A3). Returns (raw, err)."""
        try:
            return llm_sim._real_llm(system, "\n\n".join(convo), run_id=run_id, purpose="investigate"), None
        except Exception as e:  # noqa: BLE001
            return None, llm_sim.LLMUnavailable(llm_sim._classify_llm_error(e))

    def _transport_error(err, truncated):
        _log(f"investigation transport failure: {err}", "error")
        return {"answer": llm_sim.llm_error_message(str(err)), "steps": steps,
                "truncated": truncated, "error": True}

    def _feed(tool, targs, result):
        convo.append(json.dumps({"tool": tool, "args": targs}))
        convo.append(_m(f"TOOL[{tool}] RESULT:\n"
                        + json.dumps(result, default=str)[:_MAX_TOOL_RESULT_CHARS]))

    for i in range(max_steps):
        raw, err = _ask()
        if err is not None:
            return _transport_error(err, False)
        obj = _parse(raw)
        if obj is None:
            convo.append("(your last message was not valid JSON — respond with ONE "
                         "JSON object only)")
            continue
        if "final" in obj:
            if not steps:
                # A1: a {final} before ANY tool call means the model answered from
                # memory without looking. Never accept it. Nudge; if it keeps
                # bailing, force one list_findings so the answer is grounded.
                if nudges < _MIN_STEP_NUDGES:
                    nudges += 1
                    convo.append('You have not called ANY tool yet — you have seen no '
                                 'evidence. Do not answer from memory. Call a tool first '
                                 '(start with {"tool":"list_findings","args":{"limit":20}}) '
                                 'and only answer after inspecting real results.')
                    continue
                forced = _safe_tool(case_id, "list_findings", {"limit": 20})
                _enrich_mask_from_result(mask, forced)   # A8: mask row-only identifiers
                steps.append({"tool": "list_findings", "args": {"limit": 20}})
                _feed("list_findings", {"limit": 20}, forced)
                convo.append('Now answer, grounded ONLY in those findings, with one '
                             '{"final":"..."} object.')
                continue
            _log(f"investigation done in {len(steps)} tool call(s)")
            return {"answer": llm_sim._revert_mask(obj.get("final") or "", mask),
                    "steps": steps, "truncated": False}
        tool, targs = obj.get("tool"), obj.get("args") or {}
        if not enable_pivot and tool == "pivot":
            result = {"error": "unknown tool 'pivot'"}
            real_args = targs
        else:
            real_args = _revert_obj(targs, mask)          # model speaks pseudonyms
            result = _safe_tool(case_id, tool, real_args)  # A2: never raises
        _enrich_mask_from_result(mask, result)            # A8: mask row-only identifiers
        _log(f"tool: {tool}({json.dumps(real_args)[:80]})")
        steps.append({"tool": tool, "args": real_args})   # analyst-facing trace: real
        _feed(tool, targs, result)
    # out of budget -> force a final answer from what was gathered
    convo.append('Step budget reached. Give your {"final":"..."} answer now from '
                 "what the tools have shown you.")
    raw, err = _ask()
    if err is not None:
        return _transport_error(err, True)
    obj = _parse(raw) or {}
    final = obj.get("final")
    if not final:
        # A7b: never surface the raw model text (often a tool-call JSON blob) as the
        # analyst answer. Give a clean insufficient-evidence message; include the raw
        # only if it reads as prose, never a JSON blob.
        looks_prose = bool(raw) and not raw.strip().lstrip("`").startswith("{")
        final = ("The investigation reached its step budget without a conclusive, "
                 "grounded answer" + (f": {raw.strip()[:400]}" if looks_prose else
                 " — re-run the investigation or narrow the question."))
    return {"answer": llm_sim._revert_mask(final, mask),
            "steps": steps, "truncated": True}
