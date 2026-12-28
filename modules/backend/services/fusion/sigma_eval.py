"""Sigma rules, evaluated directly against log rows -- the community detection set
(SigmaHQ, /opt/sigma-rules) run over attached log data, the way Hayabusa runs it
over endpoint event logs.

One rule = a logsource (which rows it is about) + a detection (named searches and
a condition). A row is a flat dict (dotted keys for nested JSON). Matching follows
the Sigma specification: values are case-insensitive whole-value matches with
`*` / `?` wildcards unless a modifier says otherwise; a list of values is OR
(AND with `|all`); a list of maps is OR; a plain list of strings is a keyword
search over every value; the condition combines searches with and / or / not,
parentheses, "1 of x*", "all of x*", "1 of them".

Which rules run on a row is decided by the row's own shape (`profiles`): a proxy
rule only on proxy rows, an Okta rule only on Okta rows, a Windows process
creation rule only on process-creation events -- a coincidental field name in
another product's log must never fire it. A rule this engine cannot evaluate
exactly (a placeholder, an aggregation, an unknown modifier) is skipped, never
guessed at.
"""
from __future__ import annotations

import base64
import functools
import ipaddress
import os
import re

from . import keys, server_log

_APP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Splunk Security Content detections translated to Sigma and proved on their own
# attack_data recordings (scripts/dev/escu_to_sigma.py, escu_prove.py). Bundled in
# the image, so they run where /opt/sigma-rules is not installed too.
BUNDLED = os.path.join(_APP, "config", "sigma-escu")
# SigmaHQ: the copy baked into the image (SIGMA_RULES_DIR, pinned with the release,
# there offline too), else an older box's /opt/sigma-rules clone.
SIGMAHQ = next((d for d in (os.getenv("SIGMA_RULES_DIR"), "/opt/sigma-rules")
                if d and os.path.isdir(os.path.join(d, "rules"))), "/opt/sigma-rules")
# Our own AWS CloudTrail rules (exposure, privilege escalation, persistence, exfiltration,
# tampering + count rules), scored on real attack recordings; their intact.* fields come
# from services/aws/cloudtrail_enrich.py (2026-10-26).
AWS_BUNDLED = os.path.join(_APP, "config", "sigma-aws")
# Azure / Entra / Microsoft 365: one rule per act, read from services/fusion/cloud_audit.py's facts.
AZURE_BUNDLED = os.path.join(_APP, "config", "sigma-azure")
# Google Cloud, Kubernetes, Google Workspace: from services/fusion/gcp_audit.py's facts.
GCP_BUNDLED = os.path.join(_APP, "config", "sigma-gcp")
# Firewalls, VPN gateways, proxies, web application firewalls: from services/fusion/network_audit.py's facts.
NETWORK_BUNDLED = os.path.join(_APP, "config", "sigma-network")
# Servers, containers and applications: from services/fusion/server_log.py's facts.
LINUX_BUNDLED = os.path.join(_APP, "config", "sigma-linux")
# Databases, Kubernetes events, more of Google Cloud: from services/fusion/db_log.py and gcp_audit.py.
CLOUD_BUNDLED = os.path.join(_APP, "config", "sigma-cloud")
# SaaS and sign-in products: from services/fusion/saas_audit.py's facts.
SAAS_BUNDLED = os.path.join(_APP, "config", "sigma-saas")
RULE_DIRS = (os.path.join(SIGMAHQ, "rules"), os.path.join(SIGMAHQ, "rules-emerging-threats"), BUNDLED, AWS_BUNDLED,
             AZURE_BUNDLED, GCP_BUNDLED, NETWORK_BUNDLED, LINUX_BUNDLED, CLOUD_BUNDLED,
             SAAS_BUNDLED)
DEMOTE = os.path.join(os.path.dirname(BUNDLED), "sigma_demote.yaml")   # SigmaHQ rules noisy on benign data
LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MIN_LEVEL = "medium"                 # below it a rule is context, never a detection
_CACHE = {"key": None, "rules": [], "skipped": {}, "correlations": []}


# -- values -----------------------------------------------------------------------
def _wild(pat: str, cased=False, pre=False, post=False):
    """A Sigma value with * / ? wildcards (backslash escapes them) -> compiled regex.
    `pre` / `post` are the wildcards a modifier adds (contains / endswith /
    startswith): they go OUTSIDE the value, never textually after it -- a value
    ending in a backslash ("\\sysvol\\") would otherwise escape the added "*"."""
    out, i = [".*"] if pre else [], 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat) and pat[i + 1] in "*?\\":
            out.append(re.escape(pat[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    if post:
        out.append(".*")
    return re.compile("".join(out), 0 if cased else re.I | re.S)


def _longest_piece(pat: str) -> str:
    """The longest text between a value's wildcards, lower-cased: without it in a text the
    value cannot match, and `in` answers that 100 times faster than the regex."""
    parts, i = [""], 0
    while i < len(pat):
        if pat[i] == "\\" and i + 1 < len(pat) and pat[i + 1] in "*?\\":
            parts[-1] += pat[i + 1]
            i += 2
            continue
        if pat[i] in "*?":
            parts.append("")
        else:
            parts[-1] += pat[i]
        i += 1
    return max(parts, key=len).lower()


def _has_wild(s: str) -> bool:
    # Read escapes in pairs, as _wild() does: USBSTOR\\* is a backslash and THEN a
    # wildcard (a look-behind took the star for escaped and matched it literally).
    return bool(re.search(r"[*?]", re.sub(r"\\[*?\\]", "", s)))


def _unescape(s: str) -> str:
    return re.sub(r"\\([*?\\])", r"\1", s)


def _windash(v: str) -> list:
    """`-x` also as `/x`, en/em dash and horizontal bar (Windows accepts them all)."""
    out = {v}
    for a in ("-", "/", "–", "—", "―"):
        out.add(re.sub(r"(?<=\s)-|^-", a, v))
        out.add(re.sub(r"(?<=\s)/|^/", a, v))
    return sorted(out)


def _b64offset(v: bytes) -> list:
    """The three base64 encodings of `v` at offsets 0/1/2 inside a larger blob."""
    out = []
    for i in range(3):
        enc = base64.b64encode(b"\x00" * i + v).decode()
        start = (0, 2, 3)[i]
        end = len(enc) - (0, 3, 2)[(len(v) + i) % 3] if (len(v) + i) % 3 else len(enc)
        out.append(enc[start:end])
    return out


class Unsupported(Exception):
    pass


def _variants(mods, s) -> tuple:
    """(the texts a value stands for, is upper and lower case kept apart)."""
    variants = _windash(s) if "windash" in mods else [s]
    if any(m in mods for m in ("wide", "utf16le", "utf16be", "utf16", "base64", "base64offset")):
        raw = []
        for x in variants:
            b = _unescape(x).encode()
            if "wide" in mods or "utf16le" in mods:
                b = _unescape(x).encode("utf-16-le")
            elif "utf16be" in mods:
                b = _unescape(x).encode("utf-16-be")
            elif "utf16" in mods:
                b = _unescape(x).encode("utf-16")
            if "base64offset" in mods:
                raw.extend(_b64offset(b))
            elif "base64" in mods:
                raw.append(base64.b64encode(b).decode())
            else:
                raw.append(b.decode("latin-1"))
        variants = [re.sub(r"([*?\\])", r"\\\1", x) for x in raw]
        return variants, True                              # an encoding is exact
    return variants, "cased" in mods


def _matcher(mods, value):
    """(callable(field_value) -> bool) for one value under a modifier chain."""
    cased = "cased" in mods
    if "exists" in mods:
        want = str(value).lower() in ("true", "yes", "1")
        return ("exists", want)
    if value is None:
        return lambda v: v in (None, "")
    if any(m in mods for m in ("gt", "gte", "lt", "lte")):
        n = float(value)
        op = next(m for m in mods if m in ("gt", "gte", "lt", "lte"))

        def num(v, n=n, op=op):
            try:
                x = float(v)
            except (TypeError, ValueError):
                return False
            return {"gt": x > n, "gte": x >= n, "lt": x < n, "lte": x <= n}[op]
        return num
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)

        def incidr(v, net=net):
            try:
                return ipaddress.ip_address(str(v).strip()) in net
            except ValueError:
                return False
        return incidr
    if isinstance(value, bool):
        value = "true" if value else "false"
    s = str(value)
    if "re" in mods:
        flags = 0
        flags |= re.I if "i" in mods else 0
        flags |= re.M if "m" in mods else 0
        flags |= re.S if "s" in mods else 0
        rx = re.compile(s, flags)
        return lambda v, rx=rx: v is not None and rx.search(str(v)) is not None
    variants, cased = _variants(mods, s)
    pre = "contains" in mods or "endswith" in mods
    post = "contains" in mods or "startswith" in mods
    tests = []
    for x in variants:
        if _has_wild(x):
            rx = _wild(x, cased, pre, post)
            tests.append(lambda v, rx=rx: rx.fullmatch(v) is not None)
            continue
        # No wildcard of its own (nearly every Sigma value): plain string checks,
        # not a regex -- same meaning, a fraction of the cost on big exports.
        lit = _unescape(x) if cased else _unescape(x).lower()
        low = (lambda v: v) if cased else str.lower
        if pre and post:
            tests.append(lambda v, lit=lit, low=low: lit in low(v))
        elif pre:
            tests.append(lambda v, lit=lit, low=low: low(v).endswith(lit))
        elif post:
            tests.append(lambda v, lit=lit, low=low: low(v).startswith(lit))
        else:
            tests.append(lambda v, lit=lit, low=low: low(v) == lit)

    def test(v):
        if v is None:
            return False
        sv = str(v) if not isinstance(v, bool) else ("true" if v else "false")
        return any(t(sv) for t in tests)
    if len(tests) == 1:                                    # nearly every value: no generator per test
        only = tests[0]
        return lambda v: v is not None and only(str(v) if not isinstance(v, bool) else ("true" if v else "false"))
    return test


_KNOWN_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "base64", "base64offset",
               "wide", "utf16le", "utf16be", "utf16", "windash", "cidr", "exists", "gt", "gte", "lt", "lte",
               "cased", "fieldref"}


_PLAIN_MODS = {"contains", "startswith", "endswith", "cased"}


def _fast_list(mods, vals):
    """ONE test for a list of plain values (no wildcard, no encoding, not |all) --
    the common case, and the costly one: a user-agent rule lists hundreds of
    strings. equals = a set lookup, startswith / endswith = one call with a
    tuple, contains = one combined regex. Same meaning as testing them one by
    one; None when the list is not of that kind."""
    if len(vals) < 2 or any(m not in _PLAIN_MODS for m in mods):
        return None
    if any(not isinstance(v, (str, int)) or isinstance(v, bool) or _has_wild(str(v)) for v in vals):
        return None
    cased = "cased" in mods
    lits = [_unescape(str(v)) if cased else _unescape(str(v)).lower() for v in vals]
    low = (lambda v: str(v)) if cased else (lambda v: str(v).lower())
    if "contains" in mods:
        rx = re.compile("|".join(re.escape(x) for x in sorted(set(lits), key=len, reverse=True)))
        return lambda v, rx=rx, low=low: rx.search(low(v)) is not None
    if "startswith" in mods:
        t = tuple(lits)
        return lambda v, t=t, low=low: low(v).startswith(t)
    if "endswith" in mods:
        t = tuple(lits)
        return lambda v, t=t, low=low: low(v).endswith(t)
    fs = frozenset(lits)
    return lambda v, fs=fs, low=low: low(v) in fs


def _field_cond(spec, values):
    """One `field|mods: values` entry -> callable(event) -> bool."""
    parts = str(spec).split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]
    if any(m not in _KNOWN_MODS for m in mods) or "expand" in mods:
        raise Unsupported(f"modifier {mods}")
    vals = values if isinstance(values, list) else [values]
    if "fieldref" in mods:
        refs = [str(v) for v in vals]

        def fr(ev, field=field, refs=refs):
            a = ev.get(field)
            return a is not None and any(str(ev.get(r)) == str(a) for r in refs)
        return fr
    fast = _fast_list(mods, vals)
    if fast is not None:
        def cond_fast(ev, field=field, fast=fast):
            v = ev.get(field)
            if isinstance(v, list):
                return any(fast(x) for x in v if x is not None)
            return v is not None and fast(v)
        return cond_fast
    tests = [_matcher(mods, v) for v in vals]
    if tests and isinstance(tests[0], tuple):
        want = tests[0][1]
        return lambda ev, field=field, want=want: (ev.get(field) not in (None, "")) == want
    every = "all" in mods

    def cond(ev, field=field, tests=tests, every=every):
        v = ev.get(field)
        if isinstance(v, list):
            return any((all if every else any)(t(x) for t in tests) for x in v)
        return (all if every else any)(t(v) for t in tests)
    return cond


def _search(body):
    """A named search -> callable(event) -> bool."""
    if isinstance(body, dict) and len(body) == 1 and str(next(iter(body))).startswith("|"):
        # Field-less keywords with a modifier: '|all': [...] = every keyword somewhere in the
        # event. Read as a field named "" until 2026-10-20, so it never matched: 17 SigmaHQ
        # rules dead, ProxyLogon / ProxyShell (4 critical) among them.
        (mod, kws), = body.items()
        if mod.lower() != "|all":
            raise Unsupported(f"keyword modifier {mod}")
        parts = [_search(k) for k in (kws if isinstance(kws, list) else [kws])]
        return lambda ev, parts=parts: all(p(ev) for p in parts)
    if isinstance(body, dict):
        conds = [_field_cond(k, v) for k, v in body.items()]

        def every(ev, conds=conds):
            for c in conds:
                if not c(ev):
                    return False
            return True
        return every
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        maps = [_search(x) for x in body]
        return lambda ev, maps=maps: any(m(ev) for m in maps)
    if isinstance(body, (list, str, int)):                  # keywords: anywhere in the event
        kws = body if isinstance(body, list) else [body]
        if any(isinstance(k, (dict, list)) for k in kws):
            raise Unsupported("mixed keyword list")
        lits = [_unescape(str(k)).lower() for k in kws if not _has_wild(str(k))]
        wild = [(_longest_piece(str(k)), _wild(str(k)).search) for k in kws if _has_wild(str(k))]

        def kw(ev, lits=lits, wild=wild):
            # Every value in one text, a NUL between them: one look per keyword, not one per
            # keyword and column (a web log spent 39% of its time here).
            texts = ev.texts_lower()
            whole = "\0".join(texts)
            for k in lits:
                if k in whole and ("\0" not in k and k or any(k in t for t in texts)):
                    return True
            for p, rx in wild:
                if p in whole and any(p in t and rx(t) for t in texts):
                    return True
            return False
        return kw
    raise Unsupported("empty search")


# -- condition ----------------------------------------------------------------------
_TOK = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


# -- what a rule cannot match without -------------------------------------------------
# A clause: [(field, text, whole, wild)] -- when the rule matches, at least one of these
# fields holds that text (is that text, when `whole`), lower case. None: nothing certain.
# Field None is the whole row (keywords). _Index reads them to skip a rule without a try.
_NO_TEXT = {"re", "cidr", "gt", "gte", "lt", "lte", "exists", "fieldref"}


def _best(clauses):
    """Of clauses that must ALL hold, the one that says most: its shortest text is longest."""
    return max((c for c in clauses if c), key=lambda c: (min(len(t) for _, t, _, _ in c), -len(c)), default=None)


def _either(clauses):
    """One clause for alternatives; None as soon as one of them says nothing."""
    clauses = list(clauses)
    return [x for c in clauses for x in c] if clauses and all(clauses) else None


def _field_clause(spec, values):
    field, *mods = str(spec).split("|")
    mods = [m.lower() for m in mods]
    if _NO_TEXT & set(mods):
        return None
    out = []
    for v in values if isinstance(values, list) else [values]:
        if v is None:
            out.append(None)
            continue
        if isinstance(v, bool):
            v = "true" if v else "false"
        whole = not {"contains", "startswith", "endswith"} & set(mods)
        texts = [(field, _longest_piece(x), False, True) if _has_wild(x) else (field, _unescape(x).lower(), whole, False)
                 for x in _variants(mods, str(v))[0]]
        out.append(texts if all(t for _, t, _, _ in texts) else None)
    return (_best if "all" in mods else _either)(out)


def _search_clause(body):
    if isinstance(body, dict):
        if len(body) == 1 and str(next(iter(body))).startswith("|"):       # '|all': every keyword
            kws = next(iter(body.values()))
            return _best([_search_clause(k) for k in (kws if isinstance(kws, list) else [kws])])
        return _best([_field_clause(k, v) for k, v in body.items()])
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        return _either(_search_clause(x) for x in body)
    kws = [str(k) for k in (body if isinstance(body, list) else [body])]
    texts = [(None, _longest_piece(k), False, True) if _has_wild(k) else (None, _unescape(k).lower(), False, False) for k in kws]
    return texts if texts and all(t and "\0" not in t for _, t, _, _ in texts) else None


def _tree(fn, clause=None):
    fn.clause = clause
    return fn


def _condition(text, names, clauses=None):
    """Parse a condition string over the rule's search names -> callable(results), with the
    `clause` (above) it cannot be true without."""
    clauses = clauses or {}
    if "|" in text:
        raise Unsupported("aggregation")
    toks = _TOK.findall(text)
    if "".join(toks).replace(" ", "") != re.sub(r"\s+", "", text):
        raise Unsupported(f"condition {text!r}")
    pos = [0]

    def peek():
        return toks[pos[0]].lower() if pos[0] < len(toks) else None

    def take():
        pos[0] += 1
        return toks[pos[0] - 1]

    def group(pat):
        if pat.lower() == "them":
            return list(names)
        rx = _wild(pat, cased=True)
        got = [n for n in names if rx.fullmatch(n)]
        if not got:
            raise Unsupported(f"no search matches {pat}")
        return got

    def atom():
        t = peek()
        if t == "(":
            take()
            node = expr()
            if take() != ")":
                raise Unsupported("unbalanced")
            return node
        if t == "not":
            take()
            inner = atom()
            return _tree(lambda r, inner=inner: not inner(r))
        if t in ("1", "any", "all") and pos[0] + 2 < len(toks) + 1 and len(toks) > pos[0] + 2 \
                and toks[pos[0] + 1].lower() == "of":
            q = take().lower()
            take()
            members = group(take())
            if q == "all":
                return _tree(lambda r, m=members: all(r[x] for x in m), _best(clauses.get(x) for x in members))
            return _tree(lambda r, m=members: any(r[x] for x in m), _either(clauses.get(x) for x in members))
        name = take()
        if name not in names:
            raise Unsupported(f"unknown search {name}")
        return _tree(lambda r, name=name: r[name], clauses.get(name))

    def conj():
        node = atom()
        while peek() == "and":
            take()
            rhs = atom()
            node = _tree(lambda r, a=node, b=rhs: a(r) and b(r), _best([node.clause, rhs.clause]))
        return node

    def expr():
        node = conj()
        while peek() == "or":
            take()
            rhs = conj()
            node = _tree(lambda r, a=node, b=rhs: a(r) or b(r), _either([node.clause, rhs.clause]))
        return node
    node = expr()
    if pos[0] != len(toks):
        raise Unsupported(f"trailing {toks[pos[0]:]}")
    return node


def _required_names(det, conds):
    """The eventName values a rule REQUIRES, or None. Only when that is certain: one
    condition that is a plain AND chain ("a and not b and c" -- no or / parentheses /
    "of"), and one of its positive parts is a single map naming eventName exactly (no
    modifier, no wildcard). Lets evaluate skip ~95% of AWS rules per event: every rule
    was tested on every event -- 2 ms an event, 300k events in 4-5 min (2026-10-26)."""
    if len(conds) != 1:
        return None
    toks = str(conds[0]).split()
    if not toks or any(t.lower() in ("or", "of", "1", "all", "any") or "(" in t or ")" in t or "*" in t for t in toks):
        return None
    positive, neg = [], False
    for t in toks:
        lt = t.lower()
        if lt == "and":
            continue
        if lt == "not":
            neg = True
            continue
        if not neg:
            positive.append(t)
        neg = False
    for name in positive:
        sel = det.get(name)
        if isinstance(sel, dict) and "eventName" in sel:
            v = sel["eventName"]
            vals = v if isinstance(v, list) else [v]
            if vals and all(isinstance(x, str) and x and not any(c in x for c in "*?") for x in vals):
                return frozenset(x.lower() for x in vals)
    return None


def compile_rule(doc):
    """A parsed rule YAML -> compiled rule dict, or raise Unsupported."""
    det = doc.get("detection") or {}
    cond = det.get("condition")
    if not cond:
        raise Unsupported("no condition")
    conds = cond if isinstance(cond, list) else [cond]
    searches = {k: _search(v) for k, v in det.items() if k not in ("condition", "timeframe")}
    clauses = {k: _search_clause(v) for k, v in det.items() if k in searches}
    trees = [_condition(str(c), searches, clauses) for c in conds]
    ls = doc.get("logsource") or {}
    tags = [str(t) for t in doc.get("tags") or []]
    return {"id": str(doc.get("id") or doc.get("title")), "title": str(doc.get("title") or "Sigma rule"),
            "level": str(doc.get("level") or "medium").lower(),
            "description": str(doc.get("description") or "")[:600],     # the AWS scan's finding text
            "product": (ls.get("product") or "").lower() or None,
            "category": (ls.get("category") or "").lower() or None,
            "service": (ls.get("service") or "").lower() or None,
            "mitre": sorted({t.split(".", 1)[1].upper() for t in tags if re.match(r"attack\.t\d{4}", t)}),
            "searches": searches, "trees": trees,
            "names": _required_names(det, conds),
            "clause": _either(t.clause for t in trees),
            # False: a low signal normal systems also raise -- context only, never
            # counted toward a "burst of suspicious activity" (behaviour.py).
            "burst": doc.get("x-intact-burst") is not False}


def load(dirs=RULE_DIRS, min_level=MIN_LEVEL) -> dict:
    """All usable rules (cached until a rule directory changes). Returns
    {"rules": [...], "correlations": [...], "skipped": {reason: count}, "dirs": [...]}.
    A file may hold several YAML documents: a correlation rule ships beside the
    base rule it counts."""
    import yaml
    # The C parser when the image has it: the same documents, 20 s faster on the first file.
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    present = [d for d in dirs if os.path.isdir(d)]
    key = tuple((d, os.path.getmtime(d)) for d in present)
    if key == _CACHE["key"]:
        return _CACHE
    rules, skipped, pending, refs = [], {}, [], {}
    try:
        with open(DEMOTE) as fh:
            demote = set((yaml.safe_load(fh) or {}).keys())
    except Exception:                                      # noqa: BLE001 -- no list = nothing demoted
        demote = set()
    for d in present:
        # LOW rules load too: context on their own, never a detection. The bundled set's
        # (Splunk "Anomaly" signals) are what the suspicious-activity burst rule counts
        # per host; SigmaHQ's never count -- loaded since 2026-10-21 (before, its 287 low
        # rules never ran), and on the benign DC they raised two bursts out of routine
        # admin work (group member added, local user created, remote PowerShell).
        floor = min(LEVELS[min_level], LEVELS["low"])
        for root, _dirs, files in os.walk(d):
            for fn in files:
                if not fn.endswith((".yml", ".yaml")):
                    continue
                try:
                    with open(os.path.join(root, fn)) as fh:
                        docs = [x for x in yaml.load_all(fh, Loader=loader) if isinstance(x, dict)]
                except Exception:                          # noqa: BLE001
                    skipped["unreadable"] = skipped.get("unreadable", 0) + 1
                    continue
                for doc in docs:
                    if "correlation" in doc:
                        pending.append((doc, floor))
                    elif "detection" in doc:
                        for ref in (doc.get("name"), doc.get("id")):
                            if ref:
                                refs[str(ref)] = doc
                for doc in docs:
                    if "detection" not in doc:
                        continue
                    if str(doc.get("status") or "").lower() in ("deprecated", "unsupported"):
                        skipped["deprecated"] = skipped.get("deprecated", 0) + 1
                        continue
                    if LEVELS.get(str(doc.get("level") or "").lower(), 0) < floor:
                        skipped["below level"] = skipped.get("below level", 0) + 1
                        continue
                    try:
                        rule = compile_rule(doc)
                        if rule["id"] in demote:              # noisy on normal systems: context only
                            rule.update(level="low", burst=False)
                        elif d != BUNDLED and rule["level"] in ("low", "informational"):
                            rule["burst"] = False                 # SigmaHQ low: context, never a burst
                        rules.append(rule)
                    except Unsupported as e:
                        k = str(e).split(" ")[0]
                        skipped[k] = skipped.get(k, 0) + 1
                    except Exception:                          # noqa: BLE001
                        skipped["invalid"] = skipped.get("invalid", 0) + 1
    correlations, bases = [], set()
    for doc, floor in pending:
        try:
            if LEVELS.get(str(doc.get("level") or "").lower(), 0) < floor:
                skipped["below level"] = skipped.get("below level", 0) + 1
                continue
            c = compile_correlation(doc, refs)
        except Unsupported as e:
            k = str(e).split(" ")[0]
            skipped[k] = skipped.get(k, 0) + 1
            continue
        except Exception:                                  # noqa: BLE001
            skipped["invalid"] = skipped.get("invalid", 0) + 1
            continue
        correlations.append(c)
        if not c["generate"]:
            bases |= {b["id"] for b in c["bases"]}
    # A base rule counts toward its correlation; on its own one failed sign-in is
    # not a detection (Sigma's `generate: false`, the default).
    rules = [r for r in rules if r["id"] not in bases]
    _CACHE.update(key=key, rules=rules, skipped=skipped, dirs=present, correlations=correlations)
    return _CACHE


# -- correlation rules: a count over a time window -----------------------------------
# Sigma's correlation spec (event_count / value_count): rows matching a base rule,
# grouped by fields, counted -- or their distinct values of one field counted --
# within a sliding timespan. About 190 Splunk detections are of this shape ("stats
# count by user | where count > 10"): password spray, MFA floods, mass share access.
_SPAN = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.I)
_SPAN_S = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_OPS = {"gte": lambda a, b: a >= b, "gt": lambda a, b: a > b}


def _span_seconds(text) -> int:
    m = _SPAN.match(str(text or ""))
    if not m:
        raise Unsupported(f"timespan {text!r}")
    return int(m.group(1)) * _SPAN_S[m.group(2).lower()]


def compile_correlation(doc, refs) -> dict:
    """A correlation YAML -> compiled dict, or raise Unsupported. `refs` maps a base
    rule's name / id to its YAML document."""
    c = doc.get("correlation") or {}
    typ = c.get("type")
    if typ not in ("event_count", "value_count"):
        raise Unsupported(f"correlation-{typ}")          # temporal: several rules in order
    cond = c.get("condition") or {}
    op = next((k for k in _OPS if k in cond), None)
    if op is None:
        raise Unsupported("correlation-condition")       # lt / lte / eq: "too few" is not an attack
    field = cond.get("field") if typ == "value_count" else None
    if typ == "value_count" and not field:
        raise Unsupported("correlation-field")
    names = c.get("rules") or []
    names = [names] if isinstance(names, str) else names
    try:
        bases = [compile_rule(refs[str(n)]) for n in names]
    except KeyError as e:
        raise Unsupported(f"correlation-base-missing {e}") from None
    if not bases:
        raise Unsupported("correlation-no-base")
    tags = [str(t) for t in doc.get("tags") or []] + [str(t) for b in names for t in (refs[str(b)].get("tags") or [])]
    gb = c.get("group-by") or []
    return {"id": str(doc.get("id") or doc.get("name") or doc.get("title")),
            "title": str(doc.get("title") or "Sigma correlation"),
            "level": str(doc.get("level") or "medium").lower(),
            "mitre": sorted({t.split(".", 1)[1].upper() for t in tags if re.match(r"attack\.t\d{4}", t)}),
            "type": typ, "op": op, "n": int(cond[op]), "field": field,
            "group_by": [gb] if isinstance(gb, str) else list(gb),
            "timespan": _span_seconds(c.get("timespan")),
            "bases": bases, "generate": bool(doc.get("generate") or c.get("generate")),
            "burst": doc.get("x-intact-burst") is not False}


def correlate(items, correlations=None, max_members=50) -> list:
    """items: (epoch_seconds, row) pairs. One hit per correlation and group: its
    densest window, if that window meets the condition. A hit is {"rule", "group",
    "count", "first", "last", "members" (item indexes, first `max_members`)}.
    ponytail: one episode per group -- two separate floods by the same source read
    as one hit with the larger count; split by gap if an analyst needs both."""
    correlations = load()["correlations"] if correlations is None else correlations
    return [h for c, mine in zip(correlations, counted(items, correlations)) for h in counts(c, mine, max_members)]


def counted(items, correlations) -> list:
    """For each correlation the rows that count for it: [(time, item index, group, value), ...]"""
    events, cache = [[] for _ in correlations], {}
    if not correlations:
        return events
    rules = [(k, b) for k, c in enumerate(correlations) for b in c["bases"]]
    for i, (t, row) in enumerate(items):
        if t is None:
            continue
        ev = row if isinstance(row, Event) else Event(row)
        index = _index_for(rules, ev, cache)
        for k in {k for k, _ in _matching(index.candidates(ev), ev)} if index else ():
            c, val = correlations[k], None
            if c["field"]:
                val = ev.get(c["field"])
                if val in (None, "", "-"):
                    continue
                val = str(val).lower()
            events[k].append((t, i, tuple(str(ev.get(f) if ev.get(f) is not None else "") for f in c["group_by"]), val))
    return events


def counts(c, mine, max_members=50) -> list:
    """The hits of one correlation over its rows (see `counted`)."""
    hits, groups = [], {}
    for t, i, key, val in sorted(mine, key=lambda e: e[0]):
        groups.setdefault(key, []).append((t, i, val))
    for key, seq in groups.items():
        best = _densest_window(seq, c["timespan"], c["type"] == "value_count")
        if best and _OPS[c["op"]](best[0], c["n"]):
            n, lo, hi = best
            hits.append({"rule": c, "group": dict(zip(c["group_by"], key)), "key": key, "count": n,
                         "first": seq[lo][0], "last": seq[hi][0],
                         "members": [seq[j][1] for j in range(lo, hi + 1)][:max_members]})
    return hits


def _densest_window(seq, span, distinct):
    """(metric, lo, hi) of the window of `span` seconds with the most events -- or,
    with `distinct`, the most distinct values -- over time-sorted (t, i, value)."""
    best, lo, vals = None, 0, {}
    for hi, (t, _i, v) in enumerate(seq):
        if distinct:
            vals[v] = vals.get(v, 0) + 1
        while t - seq[lo][0] > span:
            if distinct:
                ov = seq[lo][2]
                vals[ov] -= 1
                if not vals[ov]:
                    del vals[ov]
            lo += 1
        metric = len(vals) if distinct else hi - lo + 1
        if best is None or metric > best[0]:
            best = (metric, lo, hi)
    return best


# -- events: a row seen the way Sigma rules name fields ------------------------------
# Taxonomy field -> where other products keep it. Sigma rules use the Sysmon / CIM
# style names; a Security 4688 event, a proxy export or a DNS log spells them
# otherwise (the role pySigma's processing pipelines play).
# The threat name an AV / EDR product gave a detection -- the field Sigma's antivirus
# rules call Signature ("HackTool:Win32/Mimikatz"). Not a bare "signature" column:
# Suricata and other IDS logs use that for their own rule names.
_THREAT_NAMES = ("threatname", "threat_name", "virusname", "virus_name", "malwarename", "malware_name",
                 "risk_name", "riskname", "detectionname", "detection_name", "infectionname", "infection_name",
                 "threat", "virus", "malware")

ALIASES = {
    # Sigma's antivirus rules (password dumpers, ransomware, web shells: mostly
    # CRITICAL) read Signature and Filename; each AV / EDR product names them its way.
    "signature": list(_THREAT_NAMES),
    "filename": ["file_name", "filepath", "file_path", "targetfilename", "path", "file.path", "file.name",
                 "objectname", "infectedfile", "infected_file"],
    # 86 SigmaHQ rules name the event provider Provider_Name (the EVTX-to-JSON name);
    # Windows event XML, NXLog and Winlogbeat call it Provider / SourceName / provider_name.
    "provider_name": ["provider", "sourcename", "providername", "winlog.provider_name",
                      "provider.#attributes.name", "provider_attributes.name"],       # evtx_dump
    # Windows events exported through Elastic (Winlogbeat / Elastic Agent): winlog.event_id
    # never matched EventID (the underscore), so no such row reached its Windows category
    # -- a PowerShell 4104 script block got no rule at all (2026-10-20 severity audit).
    "eventid": ["winlog.event_id",      # not event.code: other ECS logs carry it beside event.provider
                "eventcode"],           # Splunk's Windows exports (classic text, its JSON): EventCode
    # The event's text where a rule reads the unnamed <Data> (classic PowerShell 400/800,
    # Application-log MSSQL / MSI / ESENT, MSExchange cmdlets): Splunk's classic Windows text
    # and Winlogbeat carry it as the Message only.
    "data": ["message"],
    "scriptblocktext": ["powershell.file.script_block_text"],
    # RPC Firewall's rules say EventLog: RPCFW -- the event's provider (source).
    "eventlog": ["provider", "sourcename", "providername", "provider_name", "winlog.provider_name"],
    # Entra ID audit / Azure activity rules match the activity's name as properties.message
    # (the old Azure Monitor name, pySigma's azure pipeline maps it the same way): exports
    # write operationName / properties.activityDisplayName. 18 rules (11 high) never
    # matched a real row until 2026-10-21.
    "properties.message": ["operationname", "properties.activitydisplayname", "activitydisplayname"],
    # Graph and Microsoft-Extractor-Suite call it activityDisplayName only.
    "operationname": ["properties.activitydisplayname", "activitydisplayname"],
    # DNS rules (category dns): the record type and answer, as Zeek, Suricata EVE, Route 53
    # resolver logs and ECS write them.
    "record_type": ["qtype_name", "dns.rrtype", "query_type", "dns.question.type", "querytype"],
    "answer": ["answers", "dns.rdata", "dns.answers.data", "rdata"],
    # GCP audit rules written for Elastic's field names; the export is Cloud Logging's.
    "gcp.audit.method_name": ["protopayload.methodname"],
    # CloudTrail in OCSF (AWS Security Lake): the CloudTrail names Sigma rules use
    "eventname": ["api.operation"], "eventsource": ["api.service.name"],
    "errorcode": ["api.response.error"], "errormessage": ["api.response.message"],
    "useragent": ["http_request.user_agent"], "sourceipaddress": ["src_endpoint.ip"],
    "useridentity.type": ["actor.user.type"], "useridentity.arn": ["actor.user.uid"],
    "useridentity.accountid": ["actor.user.account.uid"], "recipientaccountid": ["cloud.account.uid"],
    "requestparameters": ["api.request.data"], "responseelements": ["api.response.data"],
    "awsregion": ["cloud.region"],
    # process telemetry: Security 4688, Defender XDR, CrowdStrike FDR, Elastic, generic
    "image": ["newprocessname", "folderpath", "imagefilename", "process.executable", "processpath",
              "actor_process_image_path", "exe", "columns.path", "processname"],
    "parentimage": ["parentprocessname", "initiatingprocessfolderpath", "process.parent.executable",
                    "parentimagefilename", "causality_actor_process_image_path"],
    "commandline": ["processcommandline", "process.command_line", "actor_process_command_line", "cmdline"],
    "parentcommandline": ["initiatingprocesscommandline", "process.parent.command_line",
                          "parentcommandline"],
    "user": ["subjectusername", "targetusername", "accountname", "user.name", "username"],
    "originalfilename": ["processversioninfooriginalfilename", "process.pe.original_file_name"],
    "c-uri": ["url", "uri", "requesturl", "url.full", "url.original", "clientrequesturi"],
    "c-uri-query": ["cs-uri-query", "url.query", "query_string", "uri_query"],
    "c-uri-stem": ["cs-uri-stem", "url.path", "uri_path"],
    # Network HTTP (Suricata http.url, Zeek uri) keeps path and query in ONE field;
    # the web server rules that look at either are contains-style, so it serves both.
    "cs-uri-query": ["c-uri-query", "url.query", "query_string", "uri_query", "url", "uri"],
    "cs-uri-stem": ["c-uri-stem", "url.path", "uri_path", "uri", "clientrequesturi", "url"],
    "c-useragent": ["useragent", "user_agent", "http_user_agent", "cs(user-agent)", "user_agent.original",
                    "http.user_agent",
                    "clientrequestuseragent", "cs-user-agent", "c-user-agent"],
    "cs-user-agent": ["c-useragent", "useragent", "user_agent", "cs(user-agent)", "user_agent.original"],
    "cs-host": ["host", "domain", "url.domain", "clientrequesthost", "cs(host)", "hostname"],
    "cs-method": ["method", "http_method", "http.request.method", "clientrequestmethod", "request_method"],
    "sc-status": ["status", "http.response.status_code", "edgeresponsestatus", "status_code"],
    "cs-referrer": ["referer", "referrer", "cs(referer)", "http.request.referrer"],
    "c-ip": ["clientip", "src_ip", "source.ip", "srcip", "httprequest.remoteip"],
    "query": ["dns.question.name", "queryname", "qname", "dns.rrname", "query_name", "domain"],
    "dst_ip": ["dstip", "destination.ip", "dest_ip", "id.resp_h", "dst"],
    "src_ip": ["srcip", "source.ip", "id.orig_h", "src"],
    "dst_port": ["dstport", "destination.port", "dest_port", "id.resp_p", "dpt"],
    "src_port": ["srcport", "source.port", "id.orig_p", "spt"],
}


@functools.lru_cache(100_000, typed=True)
def _key(name) -> str:
    # Defender writes "Threat Name", the rules say ThreatName: spaces never count.
    return str(name).lower().replace(" ", "")


@functools.lru_cache(100_000)
def _tails(key) -> tuple:
    parts = key.split(".")
    return tuple(".".join(parts[i:]) for i in range(1, len(parts)))


_NOTHING = (None, "", "-")
# An EDR has these under Windows' name, with values of its own ("RemoteInteractive" for 10, 16384 for "System").
_OWN_VALUES = {"LogonType", "IntegrityLevel"}


class Event:
    """A row with Sigma's field lookup: exact name, case-insensitive name, dotted
    suffix ("Image" finds "Event.EventData.Image"), then the taxonomy aliases."""
    __slots__ = ("row", "_low", "_last", "_texts", "_ltexts", "_ef", "_got", "_profs")

    def __init__(self, row):
        self.row = row
        self._low = None
        self._last = None
        self._texts = None
        self._ltexts = None
        self._ef = False                    # edr(): not worked out yet
        self._got = {}
        self._profs = None

    def _index(self):
        self._low, self._last = {}, {}
        # Nested JSON (CloudTrail's userIdentity: {type: Root}) is read under its dotted
        # path, as if the file had been flattened. Only the top level used to be indexed:
        # a raw CloudTrail export never matched userIdentity.type, so "AWS Root
        # Credentials" missed every root event and an "is not an assumed role" filter
        # never applied (2026-10-26). Top-level names win; depth and size are bounded.
        todo = [("", self.row, 0)]
        seen = 0
        while todo:
            pre, obj, depth = todo.pop()
            for k, v in obj.items():
                seen += 1
                if seen > 4000:
                    break
                lk = pre + _key(k)
                if isinstance(v, dict) and depth < 6:
                    todo.append((lk + ".", v, depth + 1))
                    if pre:
                        continue                  # a nested object is reached by its fields
                if self._low.get(lk) in _NOTHING:
                    self._low[lk] = v
                for tail in _tails(lk):
                    if self._last.get(tail) in _NOTHING and v is not None:
                        self._last[tail] = v

    def get(self, field):
        # Hundreds of rules ask for the same few fields: each is looked up once per row
        # (an auditd row cost 11 ms, most of it here).
        v = self.row.get(field)
        if v not in _NOTHING and field not in _OWN_VALUES:
            return v
        try:
            return self._got[field]
        except KeyError:
            v = self._got[field] = self._find(field)
            return v

    def _find(self, field):
        if self._low is None:
            self._index()
        f = _key(field)
        if f in ("eventsource", "eventname", "status") and "workload" in self._low and "operation" in self._low:
            # An O365 Management Activity record, under SigmaHQ's names for its M365 rules:
            # eventSource = Workload; eventName = the alert's Name (Security & Compliance) or
            # the Operation (an Exchange cmdlet); status = success when ResultStatus says so.
            # Before the row's own columns: an S&C alert has its own Status ("Active"), and
            # read as-is not one of the 17 rules ever fired on a real export (2026-10-20).
            o = self.own
            if f == "eventsource":
                return o("Workload")
            if f == "eventname":
                return (o("Name") if str(o("Workload")) == "SecurityComplianceCenter" else None) or o("Operation")
            rs = str(o("ResultStatus") or "")
            return ("success" if rs.lower() in ("succeeded", "success", "true", "partiallysucceeded") else
                    "failure" if rs.lower() in ("failed", "failure", "false") else rs or None)
        if f in ("user", "tty", "pwd", "command") and "_text" in self._low and "sudo" in str(self._low["_text"]):
            # sudo's own line: "sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=#-1 ; COMMAND=..."
            # (CVE-2019-14287, critical: USER=#-1 runs as root past a "!root" rule).
            m = re.search(rf"\b{f.upper()}=([^;]*?)\s*(?:;|$)", str(self._low["_text"]))
            if m:
                return m.group(1)
        if f.startswith("data.protopayload.") and "data" not in self._low:
            # GCP audit rules written for the Pub/Sub wrapping (data.protoPayload.x); a
            # Cloud Logging export has protoPayload.x, and logName / resource.type at the top.
            rest = f[len("data.protopayload."):]
            v = self.get("protoPayload." + rest)
            return v if v not in (None, "") else self.get(rest)
        if f == "status" and "keywords" in self._low and not self.own("status"):
            st = _audit_status(self.own("Keywords"))   # Splunk's Windows add-on: status from the audit keyword
            if st:
                return st
        view = self.edr()
        if view:
            # An EDR export's event read per product and event type (edr_telemetry): before
            # the aliases, since the same column means different things -- Defender's
            # FolderPath is the FILE in DeviceFileEvents, the process in DeviceProcessEvents.
            v = view["_low"].get(f)
            if v not in (None, ""):
                return v
        # A table of many kinds of event has every column on every row: an empty Image (Kibana writes
        # "-") is no value, the row's NewProcessName is. Kept only when no other name has one.
        weak = None
        for name in [f] + ALIASES.get(f, []):
            v = self._low.get(name, self._last.get(name))
            if v not in _NOTHING:
                return v
            weak = v if weak in (None, "") else weak
        if f == "targetobject" and self.own("ObjectValueName"):
            # Security 4657: \REGISTRY\MACHINE\...\Lsa + "Security Packages", as Sysmon writes it
            # (HKLM\...\Lsa\Security Packages) for the registry rules.
            key = re.sub(r"^\\REGISTRY\\MACHINE", "HKLM", str(self.own("ObjectName") or ""), flags=re.I)
            key = re.sub(r"^\\REGISTRY\\USER", "HKU", key, flags=re.I)
            return f"{key}\\{self.own('ObjectValueName')}"
        if f in ("protopayload.servicename", "protopayload.metadata.event.eventname", "eventservice", "eventname"):
            # A Workspace Reports API row, read under Cloud Logging's names (the export
            # Sigma's google_workspace.login rules are written for) or the admin rules'
            # eventService / eventName (7 medium, never matched until 2026-10-21).
            app = self.own("id.applicationName")
            if app:
                return f"{app}.googleapis.com" if f.endswith(("servicename", "eventservice")) \
                    else self.own("event.name", "events.name")
        if f == "riskeventtype":
            # Entra PIM alert incidents (Graph roleManagementAlerts) name their kind only
            # in @odata.type: "#microsoft.graph.staleSignInAlertIncident".
            t = str(self.row.get("@odata.type") or "")
            if t.endswith(("AlertIncident", "AlertConfiguration")):
                return t.rsplit(".", 1)[-1]
        if f == "details" and self.own("NewValue"):
            return self.own("NewValue")
        if f == "c-uri":
            # IIS / W3C and nginx keep path and query apart ("/shell.jsp", "cmd=id");
            # a rule on the whole URL ("*.jsp?cmd=*") reads them joined, as a proxy writes it.
            path, query = self.get("c-uri-stem"), self.get("c-uri-query")
            if path not in (None, "", "-"):
                return f"{path}?{query}" if query not in (None, "", "-") else path
        return weak

    def own(self, *names):
        """The first of these fields under the product's OWN name -- no aliases."""
        if self._low is None:
            self._index()
        for n in names:
            k = _key(n)
            v = self._low.get(k, self._last.get(k))
            if v not in (None, ""):
                return v
        return None

    def edr(self):
        """This row's Sigma view if it is an EDR export's event (edr_telemetry.view):
        {"category", "os", <Sigma field>: value, "_low": the same keyed lower-case}."""
        if self._ef is not False:
            return self._ef
        from .edr_telemetry import view
        v = view(self.own)
        if v:
            v["_low"] = {k.lower(): x for k, x in v.items() if k not in ("category", "os", "numbered")}
        self._ef = v
        return v

    def texts_lower(self):
        if self._ltexts is None:
            self._ltexts = [t.lower() for t in self.texts()]
        return self._ltexts

    def texts(self):
        if self._texts is None:
            self._texts = [str(v) for v in self.row.values() if v not in (None, "") and not isinstance(v, (dict, list))]
        return self._texts


# -- which rules a row is about -------------------------------------------------------
# Windows event -> Sigma category, by provider + EventID (the Sysmon / Security
# mapping every Sigma backend uses).
_SYSMON = {1: "process_creation", 2: "file_change", 3: "network_connection", 4: "sysmon_status",
           5: "process_termination",
           6: "driver_load", 7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread",
           10: "process_access", 11: "file_event", 12: "registry_add", 13: "registry_set",
           14: "registry_rename", 15: "create_stream_hash", 17: "pipe_created", 18: "pipe_created",
           19: "wmi_event", 20: "wmi_event", 21: "wmi_event", 22: "dns_query", 23: "file_delete",
           24: "clipboard_capture", 25: "process_tampering",
           26: "file_delete",   # deleted, and no copy kept: the rules for 23 are about the same act
           27: "file_block_executable", 28: "file_block_shredding", 29: "file_executable_detected",
           16: "sysmon_status", 255: "sysmon_error"}
_REGISTRY = {"registry_add", "registry_set", "registry_rename", "registry_delete"}
_CHANNELS = {"security": "security", "system": "system", "application": "application",
             # SigmaHQ services with no channel here until the 2026-10-20 severity audit
             # (PrintNightmare is critical): SigmaHQ's own service -> channel names.
             "microsoft-windows-printservice/operational": "printservice-operational",
             "microsoft-windows-printservice/admin": "printservice-admin",
             "microsoft-windows-dns-server/analytical": "dns-server-analytic",
             "microsoft-windows-dnsserver/analytical": "dns-server-analytic",   # Windows' own spelling
             "microsoft-windows-certificateservicesclient-lifecycle-system/operational":
                 "certificateservicesclient-lifecycle-system",
             "microsoft-windows-smbclient/connectivity": "smbclient-connectivity",
             "microsoft-windows-powershell/operational": "powershell",
             "windows powershell": "powershell-classic", "microsoft-windows-sysmon/operational": "sysmon",
             "microsoft-windows-windows defender/operational": "windefend",
             "microsoft-windows-taskscheduler/operational": "taskscheduler",
             "microsoft-windows-bits-client/operational": "bits-client",
             "microsoft-windows-dns-client/operational": "dns-client",
             "microsoft-windows-wmi-activity/operational": "wmi",
             "microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager",
             "microsoft-windows-codeintegrity/operational": "codeintegrity-operational",
             "microsoft-windows-applocker/exe and dll": "applocker",
             "microsoft-windows-smbclient/security": "smbclient-security",
             "microsoft-windows-ntlm/operational": "ntlm", "directory service": "directory-service",
             "dns server": "dns-server", "microsoft-windows-firewall-with-advanced-security/firewall": "firewall-as",
             # the rest of SigmaHQ's Windows services (sigma's windows pipeline names these channels)
             "microsoft-windows-appxdeploymentserver/operational": "appxdeployment-server",
             "msexchange management": "msexchange-management",
             "microsoft-iis-configuration/operational": "iis-configuration",
             "microsoft-windows-security-mitigations/kernelmode": "security-mitigations",
             "microsoft-windows-security-mitigations/usermode": "security-mitigations",
             "microsoft-windows-shell-core/operational": "shell-core",
             "microsoft-windows-driverframeworks-usermode/operational": "driver-framework",
             "openssh/operational": "openssh",
             "microsoft-windows-appxpackaging/operational": "appxpackaging-om",
             "microsoft-windows-appmodel-runtime/admin": "appmodel-runtime",
             "microsoft-windows-capi2/operational": "capi2",
             "microsoft-servicebus-client": "microsoft-servicebus-client",
             "microsoft-windows-diagnosis-scripted/operational": "diagnosis-scripted",
             "microsoft-windows-ldap-client/debug": "ldap",
             "microsoft-windows-lsa/operational": "lsa-server",
             "microsoft-windows-certificateservicesclient-lifecycle-system/operational":
                 "certificateservicesclient-lifecycle-system",
             "microsoft-windows-smbserver/connectivity": "smbserver-connectivity"}


def _has(ev, *names):
    """Has one of these fields under its OWN name (exact, case-insensitive or dotted
    suffix) -- never via the taxonomy aliases: a row's shape is judged on what the
    product wrote, or a web server's cs-uri-stem would make it a proxy log."""
    if ev._low is None:
        ev._index()
    for n in names:
        if n in ev.row and ev.row[n] not in (None, ""):
            return True
        f = _key(n)
        v = ev._low.get(f, ev._last.get(f))
        if v not in (None, ""):
            return True
    return False


# Application and web-server error logs SigmaHQ writes keyword rules for.
_APP_LOGS = {("jvm", "application", None), ("spring", "application", None), ("velocity", "application", None),
             ("nodejs", "application", None), ("sql", "application", None), (None, None, "apache"),
             (None, None, "nginx"), ("django", "application", None), ("ruby_on_rails", "application", None)}
# Not ("python", "application"): its rule's keywords are generic exception names (OperationalError,
# IntegrityError) a normal application logs on any database hiccup -- noise without a benign set.


# Appliance logs SigmaHQ writes exploit-indicator keyword rules for (FortiOS SSL-VPN
# CVE-2022-42475 files, PAN-OS GlobalProtect CVE-2024-3400, Cisco IOS XE CVE-2023-20198):
# the indicators are specific, so any free-text line may be checked.
_DEVICE_INDICATORS = {("fortios", None, "sslvpnd"), ("paloalto", "appliance", "globalprotect"),
                      ("cisco", None, "syslog"),
                      # router syslog: BGP / LDP MD5 authentication failures (their rules need
                      # the router's own message: IP-TCP-3-BADAUTH, BGP_AUTH_FAILED, ...)
                      ("cisco", None, "bgp"), ("cisco", None, "ldp"), ("huawei", None, "bgp"),
                      ("juniper", None, "bgp")}
_ASA_COMMAND_IDS = {"111008", "111009", "111010"}             # "User 'x' executed the '...' command"


# Products that only saas_audit.py reads: the logsource of the rules that were there before, if any
_SAAS_ONLY = {"auth0": None, "jumpcloud": None, "pingone": None, "pingfederate": None, "keycloak": None, "duo": ("cisco", None, "duo"),
              "onelogin": ("onelogin", None, "onelogin.events"),
              **dict.fromkeys(("alibaba_cloud", "anthropic", "asana", "atlassian", "azure_devops", "bitwarden", "box", "canary", "carbonblack_audit", "circleci",
                               "crowdstrike_audit", "databricks", "docker_hub", "dropbox", "github_webhook", "gitlab", "gmail", "mongodb_atlas", "netskope", "notion",
                               "onepassword", "openai", "oracle_cloud", "pingid", "proofpoint", "push_security", "snyk", "sublime", "tailscale",
                               "teleport", "terraform_cloud", "tines", "vault", "wiz", "zendesk", "zoom")),
              "zscaler": ("network_device", None, None)}


def profiles(row) -> set:
    """{(product, category, service)} this row is evidence for. Unknown parts are
    None; a rule matches when every part it names is in one of the tuples."""
    ev = row if isinstance(row, Event) else Event(row)
    if ev.row.get("intact.edge") == "account":             # Cloudflare's audit log has the method and path of an
        return {("network_device", None, None)}            # API call: read as a request of a web client
    saas = ev.row.get("intact.saas")
    saas = saas if saas in (*_SAAS_ONLY, "okta", "github", "slack", "salesforce", "snowflake") else None
    out = {(saas, None, "intact")} if saas else set()
    if saas in _SAAS_ONLY:             # the product is known: no guess by its field names
        return out | ({_SAAS_ONLY[saas]} - {None})
    chan = str(ev.get("Channel") or ev.get("LogName") or ev.get("log_name") or "").lower()
    eid = ev.get("EventID") or ev.get("EventCode") or (ev.get("Id") if _has(ev, "LogName", "ProviderName") else None)
    # Google Cloud Logging has a logName (projects/x/logs/y) and an operation.id or an eventId too: read as a
    # Windows event, not one Google or Kubernetes rule ran on such a row (2026-12-27).
    # So does Defender's CloudAppEvents, whose raw event of Azure has an EventId and a ProviderName (2026-12-28).
    cloud_app = _has(ev, "IsAnonymousProxy") and _has(ev, "ActivityObjects")
    if cloud_app:
        out.add(("m365", None, "cloud_app"))
    if "/logs/" in chan or cloud_app:
        eid = None
    prov = str(ev.get("Provider") or ev.get("Provider.#attributes.Name") or ev.get("Provider_Name")
               or ev.get("SourceName") or ev.get("ProviderName") or ev.get("provider_name")
               or "").lower()                         # NXLog, PowerShell, Winlogbeat names for the provider
    view = ev.edr()
    if view and view.get("numbered"):                      # Sysmon's number for an EDR's event: it has no Windows log
        eid = None
    if eid not in (None, "") and (chan or prov):
        try:
            eid = int(float(str(eid).strip()))             # "4688.0": a number column with a gap in it
        except (ValueError, OverflowError):
            eid = None
        # Sysmon for Linux shares the event IDs, on channel "Linux-Sysmon/Operational":
        # profiled as Windows, no Linux Sigma rule ever ran on it (2026-10-15).
        lin = "linux-sysmon" in chan or "linux-sysmon" in prov
        osname = "linux" if lin else "windows"
        svc = _CHANNELS.get(chan)
        if not lin:
            out.add(("windows", None, svc))
        if "sysmon" in chan or "sysmon" in prov:
            cat = _SYSMON.get(eid)
            if cat:
                out.add((osname, cat, "sysmon"))
                if cat in _REGISTRY:
                    out.add(("windows", "registry_event", "sysmon"))
                # Sysmon 12 is a key or value added OR deleted; its EventType says which.
                if eid == 12 and "create" not in str(ev.get("EventType") or "").lower():
                    out.add(("windows", "registry_delete", "sysmon"))
                if cat == "dns_query":                 # a DNS query: the generic DNS rules apply too
                    out.add((None, "dns", None))
        if eid == 4688:
            out.add(("windows", "process_creation", "security"))
        if prov == "rpcfw":
            # Zero Networks RPC Firewall audits (Application log, provider RPCFW): 17 high
            # Sigma rules -- DCSync, remote service / task / registry lateral movement.
            out.add(("rpc_firewall", "application", None))
        if eid == 4663 and chan == "security":
            # An object was accessed (file auditing): the reads Sigma's file_access rules are
            # about -- DPAPI master keys, Credential Manager, browser and wallet files (6 medium).
            out.add(("windows", "file_access", None))
        if eid == 4657 and chan == "security":                 # registry value modified (object auditing)
            out.add(("windows", "registry_set", "security"))
            out.add(("windows", "registry_event", "security"))
        if eid in (4104, 4103) and "powershell" in chan:
            out.add(("windows", "ps_script" if eid == 4104 else "ps_module", "powershell"))
        if eid in (400, 403, 600, 800) and chan == "windows powershell":
            out.add(("windows", "ps_classic_start" if eid == 400 else "ps_classic_provider_start", "powershell-classic"))
        if _has(ev, *_THREAT_NAMES):                       # Defender 1116 / 1117: the threat it named
            out.add((None, "antivirus", None))
        return out
    # Process telemetry from an EDR export (no Windows event envelope): a command
    # line next to an image path is a process creation, on Windows when the path is.
    if view:
        # Sysmon's own service name too: Splunk's rules for its categories ask for it.
        for svc in (None, "sysmon") if view["os"] == "windows" else (None,):
            out.add((view["os"], view["category"], svc))
            if view["category"].startswith("registry_"):
                out.add((view["os"], "registry_event", svc))
            if view["category"] == "file_rename":
                out.add((view["os"], "file_event", svc))
        if view["category"] == "dns_query":
            out.add((None, "dns", None))
    cmd = ev.get("CommandLine")
    proc = ev.get("Image") or ev.get("FileName") or ev.get("process.name") or ev.get("ProcessName")
    # (An EDR's own non-process event -- a logon, a connection -- is never guessed into one.)
    if not view and cmd not in (None, "") and proc not in (None, "") and not _edr_family(ev):
        win = "\\" in str(proc) or str(proc).lower().endswith(".exe") or ".exe" in str(cmd).lower()
        out.add(("windows" if win else "linux", "process_creation", None))
    # osquery process events: macOS EndpointSecurity (es_process_events) or the Linux
    # audit / eBPF tables. Exec, fork and exit rows count alike (an exit row only repeats the path).
    oq = str(ev.get("name") or "")
    if oq in ("es_process_events", "process_events", "bpf_process_events") and _has(ev, "columns.path"):
        out.add(("macos" if oq.startswith("es_") else "linux", "process_creation", None))
    if _has(ev, "eventType") and _has(ev, "actor.alternateId", "actor.id", "displayMessage"):
        out.add(("okta", None, "okta"))
    if _has(ev, "userPrincipalName") and _has(ev, "appDisplayName", "ResultType", "resultType", "status.errorCode",
                                              "conditionalAccessStatus", "ConditionalAccessStatus"):
        out.add(("azure", None, "signinlogs"))
    if _has(ev, "activityDisplayName", "ActivityDisplayName", "OperationName") and _has(
            ev, "targetResources", "TargetResources", "initiatedBy", "InitiatedBy", "LoggedByService", "Category"):
        out.add(("azure", None, "auditlogs"))
    if _has(ev, "operationName") and _has(ev, "resourceId", "ResourceId", "properties.eventCategory"):
        out.add(("azure", None, "activitylogs"))
    cloud = ev.row.get("intact.cloud")
    if ev.row.get("intact.app"):       # a Workspace event in Cloud Logging, under the names of the Reports API
        out.add(("gcp", None, "google_workspace.admin"))
        out.add(("google_workspace", None, "google_workspace.admin"))
    if cloud and cloud not in ("gcp", "kubernetes", "workspace"):
        out.add(("azure", None, "intact"))
        if cloud == "azure":           # Sentinel's OperationNameValue, the az command line's {value: ...}, Elastic
            out.add(("azure", None, "activitylogs"))
        elif cloud == "entra":
            out.add(("azure", None, "auditlogs"))
    if ev.row.get("intact.kube_event"):                    # what a cluster reports, not a request to its API
        out.add(("kubernetes", None, "events"))
    if ev.row.get("intact.db"):        # a database server's log (db_log.py)
        if ev.row["intact.db"] in ("postgresql", "mysql", "sqlserver", "mongodb", "redis"):
            out.add(("database", None, ev.row["intact.db"]))
        out.add(("sql", "application", None))              # SQL errors that show an injection
    if _has(ev, "riskEventType"):
        out.add(("azure", None, "riskdetection"))
    # O365 Management Activity: Workload, or (a field-trimmed export) RecordType /
    # the organisation next to Operation and UserId.
    if _has(ev, "Operation") and (_has(ev, "Workload") or (_has(ev, "UserId") and _has(
            ev, "RecordType", "OrganizationId", "OrganizationName"))):
        out.add(("m365", None, "threat_management"))
        out.add(("m365", None, "audit"))
        out.add(("m365", None, "exchange"))              # Add-FederatedDomain and the like
        out.add(("m365", None, "threat_detection"))      # S&C "Activity from suspicious IP addresses"
    if _has(ev, "NetworkMessageId") and _has(ev, "EmailDirection", "IsClickedThrough"):
        out.add(("m365", None, "defender_mail"))         # Defender XDR EmailEvents and UrlClickEvents
    if _has(ev, "protoPayload.methodName", "protoPayload.serviceName"):
        out.add(("gcp", None, "gcp.audit"))
        out.add(("gcp", None, "google_workspace.login"))   # Workspace logs exported to Cloud Logging
    if _has(ev, "id.applicationName") or (_has(ev, "events") and _has(ev, "actor.email")):
        # The Workspace Reports API: Sigma's login rules (suspicious login, government-backed
        # attack warning, out-of-domain forwarding) read it under Cloud Logging's names.
        out.add(("gcp", None, "google_workspace.login"))
        out.add(("gcp", None, "google_workspace.admin"))
        out.add(("google_workspace", None, "google_workspace.admin"))
    if _has(ev, "eventSource") and _has(ev, "eventName") and _has(ev, "awsRegion", "userIdentity.type",
                                                                   "recipientAccountId"):
        out.add(("aws", None, "cloudtrail"))
    if _has(ev, "api.operation") and str(ev.get("metadata.product.name") or "").lower() == "cloudtrail":
        out.add(("aws", None, "cloudtrail"))                # the same log as OCSF (AWS Security Lake)
    if _has(ev, "action") and _has(ev, "actor", "actor_id") and _has(ev, "org", "repo", "business", "@timestamp"):
        out.add(("github", None, "audit"))
    if _has(ev, "action") and _has(ev, "actionlabel") and _has(ev, "isotimestamp", "timestamp"):
        out.add(("cisco", None, "duo"))                     # Duo Admin API administrator log
    if _has(ev, "EventType") and _has(ev, "InitiatorIP") and _has(ev, "DeviceUUID", "ConnectionID"):
        out.add(("cisco", None, "secure_firewall"))         # FTD / FMC eStreamer record
    if _has(ev, "verb") and (_has(ev, "objectRef.resource") or _has(ev, "requestURI") and _has(ev, "user.username")):
        out.add(("kubernetes", None, "audit"))              # API server audit event (audit.k8s.io)
        # SigmaHQ files half its Kubernetes rules under category: application (exec into a
        # pod, events deleted, hostPath mounts ...): the same log.
        out.add(("kubernetes", "application", "audit"))
    if _has(ev, "type") and re.match(r"audit\(", str(ev.get("msg") or "")):
        out.add(("linux", None, "auditd"))
    if _has(ev, "certificate.serial") and _has(ev, "certificate.subject", "certificate.issuer"):
        out.add(("zeek", None, "x509"))                     # x509.log: no connection tuple
    if _has(ev, "id.orig_h"):
        if _has(ev, "query", "qtype_name"):
            out.add(("zeek", None, "dns"))
        elif _has(ev, "method") and _has(ev, "uri"):
            out.add(("zeek", None, "http"))
        elif _has(ev, "request_type", "client") and _has(ev, "service", "cipher"):
            out.add(("zeek", None, "kerberos"))
        elif _has(ev, "endpoint") and _has(ev, "operation"):
            out.add(("zeek", None, "dce_rpc"))
        elif _has(ev, "path", "name") and _has(ev, "action") and "smb" in str(ev.row).lower()[:4000]:
            out.add(("zeek", None, "smb_files"))
        elif _has(ev, "security_protocol", "keyboard_layout", "client_build") and _has(ev, "cookie", "result"):
            out.add(("zeek", None, "rdp"))
        else:
            out.add(("zeek", None, "conn"))
    # A proxy log names the full destination (scheme://host/... or cs-host); a web
    # server log only the path it served. Sigma keeps them apart (a crawler is
    # normal on a web server and odd leaving a workstation).
    urls = [str(ev.get(n) or "") for n in ("c-uri", "url", "requesturl", "url.full", "url.original")]
    # ("next=http://..." is the query of a request to this server: c-uri falls back to the query.)
    full_url = any("://" in u[:12] and u != ev.row.get("cs-uri-query") for u in urls)
    # A firewall URL log writes "host/path" without a scheme; next to the two
    # addresses of the connection it is the same request a proxy logs.
    host_path = any(re.match(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d+)?/", u) for u in urls)
    if ((full_url or _has(ev, "cs-host", "c-uri")) and _has(ev, "c-useragent", "cs-host", "cs-method", "useragent",
                                                            "user_agent", "method", "http.request.method")) \
            or (host_path and _has(ev, "dst_ip", "dstip", "destination.ip", "dst")) \
            or (_has(ev, "url", "c-uri") and _has(ev, "urlcategory", "url_category", "urlclass", "urlsupercategory")):
        # (A URL with its category: only a secure web gateway / URL filter writes one --
        # Zscaler NSS logs "host" without a path and the server as "serverip".)
        if not _has(ev, "httprequest.remoteip"):            # Google's load balancer: a server's log
            out.add((None, "proxy", None))
    # HTTP seen on the wire (Suricata http / fileinfo, Zeek http.log): both ends of
    # the request are in it, so the proxy AND web server rules are about it.
    if _has(ev, "http.url", "uri") and _has(ev, "http.http_user_agent", "http.hostname", "user_agent", "host") \
            and _has(ev, "http.http_method", "method", "http.status", "status_code"):
        out.add((None, "proxy", None))
        out.add((None, "webserver", None))
    if _has(ev, "cs-uri-stem", "cs-uri-query", "request", "uri_path", "url.path", "clientrequesturi") and \
            _has(ev, "sc-status", "status", "http.response.status_code", "edgeresponsestatus"):
        out.add((None, "webserver", None))
    if _has(ev, "query", "dns.question.name", "queryname", "qname", "dns.rrname", "query_name") and not _has(ev, "c-uri", "url"):
        out.add((None, "dns", None))
    if _has(ev, "src_ip", "srcip", "source.ip", "src", "sourceaddress", "source address", "srcaddr") \
            and _has(ev, "dst_ip", "dstip", "destination.ip", "dst", "destinationaddress", "destination address",
                     "dstaddr", "dest_ip") \
            and _has(ev, "dst_port", "dstport", "destination.port", "dpt", "dest_port", "action", "destination port", "dstport"):
        out.add((None, "firewall", None))
    if ev.row.get("intact.web"):                            # a request a web server answered (server_log.py)
        out.add((None, "webserver", None))
        out.add(("server", None, "web"))
    if ev.row.get("intact.line") in ("keycloak", "falco"):
        out.add(("server", None, ev.row["intact.line"]))
    if ev.row.get("intact.sql"):
        out.add((None, "database", None))
        out.add(("server", None, "sql"))
    if _has(ev, "_text") and (not out or ev.row.get("intact.line") == "text"):
        # A free-text line: the keyword rules of the syslog services it may come from.
        for svc in (None, "auth", "sshd", "syslog", "sudo", "cron", "vsftpd", "guacamole", "clamav"):
            # The cron rule is the one word REPLACE: it matched lower(replace(...)) in each SQL line of a program.
            if svc != "cron" or "cron" in str(ev.get("_text")).lower():
                out.add(("linux", None, svc))
        # Application and web-server error logs: keyword rules for exploit fingerprints
        # (JNDI / Log4Shell, OGNL, SpEL, SSTI, SQL errors, segfaults; 11 high). Only the
        # fingerprint text matches, so other lines stay quiet.
        out.update(_APP_LOGS)
        out.update(_DEVICE_INDICATORS)
        # ESXi syslog too. The ESXi rules match ESXi-only text (esxcli ...,
        # vob.user.ssh.enabled), so other lines stay quiet.
        out.add(("esxi", None, None))
        out.add(("server", None, "line"))
    if str(ev.row.get("@odata.type") or "").endswith(("AlertIncident", "AlertConfiguration")):
        # Entra ID PIM alerts (Graph /identityGovernance/roleManagementAlerts): 7 high
        # Sigma rules -- roles assigned outside PIM, no MFA on activation, stale admins.
        out.add(("azure", None, "pim"))
    if _has(ev, "stack_trace", "stacktrace", "exception", "logger_name", "logger", "loggername") \
            and _has(ev, "message", "msg", "log", "stack_trace", "exception"):
        out.update(_APP_LOGS)                              # a structured application log (JSON logging)
    if _has(ev, "msg", "message") and _has(ev, "level", "severity", "syslog_header") and len(ev.row) <= 8:
        # A small "level + message" log line (GlobalProtect gpsvc.log, a JSON app log, a
        # syslog line carrying JSON): the keyword fingerprints may read it like free text.
        # Not a rich event record (a Windows event also has Level and Message).
        out.update(_APP_LOGS)
        out.update(_DEVICE_INDICATORS)
    if _has(ev, "COMMAND") and _has(ev, "TTY", "PWD"):
        # A file of sudo lines only is read as key=value (TTY=, PWD=, USER=, COMMAND=):
        # still sudo's log, for its rules (CVE-2019-14287 USER=#-1, critical).
        out.add(("linux", None, "sudo"))
    if _has(ev, "event_type_id") and _has(ev, "account_id"):
        # OneLogin Events API (/api/1/events): account locked / suspended, user assumed.
        out.add(("onelogin", None, "onelogin.events"))
    if _has(ev, "logtype") and _has(ev, "node_id"):
        # OpenCanary honeypot events (24 high Sigma rules, one per logtype): any touch
        # of a canary is an intruder's.
        out.add(("opencanary", "application", None))
    if _has(ev, "auditType.category") and _has(ev, "auditType.action"):
        # Atlassian Data Center audit log (Bitbucket's log/audit/*.audit.log, the REST
        # /rest/auditing events): Sigma's Bitbucket rules -- 2 CRITICAL (unauthorized
        # access, unauthorized full data export) -- had no row to run on.
        out.add(("bitbucket", None, "audit"))
    if _has(ev, *_THREAT_NAMES):
        # An AV / EDR detection: the product named the threat. Sigma's antivirus rules
        # match that name whichever product wrote it (2026-10-20: 6 critical and 3 high
        # rules could never fire -- no row was ever an antivirus row).
        out.add((None, "antivirus", None))
    if _has(ev, "devid", "devname") and _has(ev, "logid", "vd", "logdesc"):
        # A FortiGate key=value log (FortiOS): the SSL-VPN exploit indicators (CVE-2022-42475)
        # are file paths in its values.
        out.add(("fortios", None, "sslvpnd"))
        if _has(ev, "cfgpath"):
            # A configuration change (logid 0100044547 "Object attribute configured"):
            # Sigma's FortiGate rules -- new admin, firewall policy, SSL-VPN settings (7 medium).
            out.add(("fortigate", None, "event"))
    if _has(ev, "cisco_command") or (_has(ev, "command") and str(ev.get("message_id")) in _ASA_COMMAND_IDS):
        # Cisco command accounting: the AAA rules' keywords ("username", "no logging")
        # are about the commands an admin typed -- never any other line.
        out.add(("cisco", None, "aaa"))
    if _has(ev, "_text") and _has(ev, "message_id") and re.search(r"%(ASA|FTD)-\d-", str(ev.get("_text"))):
        out.add(("cisco", None, "asa"))                     # ASA / FTD syslog (fields from sigma_event)
    if ev.row.get("intact.device") or ev.row.get("intact.waf"):
        out.add(("network_device", None, None))             # config/sigma-network, facts from network_audit.py
    return out


class _Lazy(dict):
    """Search results computed on first use: "selection and not filter" never runs
    the filter when the selection already failed."""
    __slots__ = ("_s", "_ev")

    def __init__(self, searches, ev):
        super().__init__()
        self._s, self._ev = searches, ev

    def __missing__(self, name):
        v = self[name] = self._s[name](self._ev)
        return v


def _applies(rule, profs) -> bool:
    for p, c, s in profs:
        # "web" is Splunk's Web data model (rules from sigma-escu): any HTTP record, a
        # proxy's or firewall's URL log as much as a web server's access log.
        cat_ok = rule["category"] in (None, c) or (rule["category"] == "web" and c in ("proxy", "webserver"))
        if (rule["product"] in (None, p) and cat_ok and rule["service"] in (None, s)
                and (rule["product"] or rule["category"] or rule["service"])):
            return True
    return False


def _audit_status(kw):
    """A Windows Security event's Keywords -> "success" / "failure": the text an export
    writes ("Audit Success") or the raw mask (0x8020000000000000: bit 53 success, 52 failure)."""
    k = str(kw or "").strip().lower()
    if "audit success" in k:
        return "success"
    if "audit failure" in k:
        return "failure"
    if k.startswith("0x"):
        try:
            n = int(k, 16)
        except ValueError:
            return None
        return "success" if n & 0x20000000000000 else "failure" if n & 0x10000000000000 else None
    return None


def _edr_family(ev) -> bool:
    from .edr_telemetry import not_a_process
    return not_a_process(ev.own)


def lowered(ev) -> int:
    """The highest level that is only context on this row, 0 for none.
    - The platform's own controllers write most of a cluster's log: what is medium when a person does
      it is context when they do. High stays: an attacker can use their accounts too.
    - One request that a web application firewall judged, or that the web server refused or did not find
      (4xx), sent to another address (301, 308) or did not get (502-504, 52x, 53x of a gateway), at any level:
      the internet asks for /.git/config all day. The count rules of
      config/sigma-network and web_behaviour.py say when it matters. Not for a client inside whose
      request went through a proxy: malware asks there for a page that is gone. Nor for a payload that
      works although the answer is an error (server_log.py: Log4Shell)."""
    if ev.row.get("intact.waf"):
        return 4
    if ev.row.get("intact.routine") == "true":
        return 2
    if server_log.NOT_SERVED.fullmatch(str(ev.get("sc-status") or "").strip()) \
            and not (ev.row.get("intact.web") and ev.row.get("intact.refused") != "true"):
        if ev._profs is None:
            ev._profs = profiles(ev)
        if (None, "webserver", None) in ev._profs and ((None, "proxy", None) not in ev._profs
                                                       or keys._public_ip(str(ev.get("c-ip") or ""))):
            return 4
    return 0


def refused(ev) -> bool:
    """Did Windows refuse what this row is about? Object access is logged for both answers, and most rules do
    not look: three refused tries to copy the directory were told as a stolen domain (2026-12-28)."""
    return str(ev.get("EventID") or "").strip() in ("4656", "4662", "4663", "5145") and _audit_status(ev.get("Keywords")) == "failure"


ONE_LESS = {"critical": "high", "high": "medium", "medium": "low"}


def evaluate(row, rules=None, _cache=None) -> list:
    """The rules (level >= medium) that match one row, best first."""
    rules = load()["rules"] if rules is None else rules
    ev = row if isinstance(row, Event) else Event(row)
    index = _index_for(enumerate(rules), ev, _cache if _cache is not None else {})
    hits = _matching(index.candidates(ev), ev) if index else []
    to = lowered(ev)
    if to:
        hits = [(i, {**r, "level": "low", "burst": False} if LEVELS.get(r["level"], 0) <= to else r) for i, r in hits]
    return [r for _, r in sorted(hits, key=lambda x: -LEVELS.get(x[1]["level"], 0))]


class _Index:
    """Some rules, and which of them can match a row at all, without a try of each. A rule
    waits under the text it cannot match without ("\\\\whoami.exe" in Image): rules that need
    the same text share one look, and a value's rules are remembered, since a log repeats
    its values. A process event tried more than 1,000 rules in full; now a few."""
    KEPT, LONG = 5000, 500                                 # values remembered per field; longer texts rarely repeat

    def __init__(self, rules):
        self.always, self.fields = [], {}
        for x in rules:
            if not x[1].get("clause"):
                self.always.append(x)
            for field, text, whole, wild in x[1].get("clause") or ():
                wholes, parts, wilds, _ = self.fields.setdefault(field, ({}, {}, [], {}))
                (wholes if whole else parts).setdefault(text, []).append(x)
                if wild:
                    wilds.append(x)

    def candidates(self, ev) -> list:
        out = {id(x): x for x in self.always}
        for field, (wholes, parts, wilds, seen) in self.fields.items():
            v = "\0".join(ev.texts_lower()) if field is None else ev.get(field)
            for one in v if isinstance(v, list) else (v,):
                if one is None:
                    continue
                t = str(one).lower()
                got = seen.get(t)
                if got is None:
                    got = list(wholes.get(t, ()))
                    for text, rules in parts.items():
                        if text in t:
                            got += rules
                    # A wildcard's regex knows letters lower() does not (a long s is an s).
                    if not t.isascii():
                        got += wilds
                    if len(t) <= self.LONG:
                        if len(seen) >= self.KEPT:
                            seen.clear()
                        seen[t] = got
                for x in got:
                    out[id(x)] = x
        return sorted(out.values(), key=lambda x: x[0])


def _index_for(rules, ev, cache):
    """The _Index of the rules for this kind of row, None when the row is of no known kind.
    The kind is worked out for each row: a memory per set of columns gave a macOS row the
    answer of a Linux one with the same columns, so its rules did not run."""
    if ev._profs is None:
        ev._profs = profiles(ev)
    if not ev._profs:
        return None
    key = tuple(sorted(map(str, ev._profs)))
    if key not in cache:
        cache[key] = _Index([x for x in rules if _applies(x[1], ev._profs)])
    return cache[key]


def _matching(rules, ev) -> list:
    hits = []
    name = ev.get("eventName")
    name = str(name).lower() if name is not None else None
    for i, r in rules:
        if r.get("names") is not None and name not in r["names"]:
            continue                                # it requires another eventName (_required_names)
        try:
            res = _Lazy(r["searches"], ev)          # a search runs only if the condition asks
            for t in r["trees"]:
                if t(res):
                    hits.append((i, r))
                    break
        except Exception:                                  # noqa: BLE001 -- one odd value, not the file
            continue
    return hits
