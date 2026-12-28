"""Behaviour rules: what only MANY rows of a pure log show.

A vendor verdict or a Sigma rule judges one row. A firewall flow log, an IdP
sign-in log or an auth.log is mostly rows that are each harmless: the attack is
the pattern -- forty failed logins then a success, one address trying a hundred
accounts, a host touching every port, a connection every 60 seconds to the same
place. These rules count those patterns over the normalized rows (so every
vendor's export works the same) and turn each occurrence into ONE detection row
with its counts, time span and example rows. Thresholds live in the `behaviour:`
section of config/external_log_rules.yaml.

Deterministic: a fixed threshold over a sliding time window, nothing inferred.
"""
from __future__ import annotations

import functools
import math
import ipaddress
import re
import statistics

from . import keys, server_log, web_behaviour

DEFAULTS = {
    "brute-force": {"failures": 10, "window_s": 600, "success_within_s": 1800, "period_s": 3600,
                    "severity": "medium", "severity_with_success": "high"},
    "password-spray": {"users": 10, "window_s": 1800, "severity": "high"},
    "distributed-spray": {"users": 20, "sources": 3, "window_s": 3600, "recover_s": 1800, "severity": "high"},
    "mfa-fatigue": {"denials": 5, "window_s": 900, "severity": "medium", "severity_with_success": "high"},
    "port-scan": {"ports": 25, "window_s": 300, "severity": "medium"},
    "host-sweep": {"hosts": 25, "window_s": 300, "severity": "medium"},
    # max_interval_s: a fixed hourly check-in with zero jitter is what update and
    # IoT telemetry look like (a Hue bridge, every 3,600 s, in the IoT-23 benign
    # capture); C2 beacons run seconds to minutes. Slower beacons are the trade.
    "beaconing": {"connections": 20, "min_span_s": 1800, "max_jitter": 0.2, "min_interval_s": 10,
                  "max_interval_s": 1800, "severity": "medium"},
    # SSH (22) is left out: jump hosts take it from the internet by design.
    "inbound-remote-admin": {"ports": [3389, 5900, 5985, 5986, 445, 135, 139, 23], "severity": "medium"},
    "outbound-flood": {"connections": 1000, "window_s": 60, "severity": "high"},
    "c2-retry": {"attempts": 200, "window_s": 3600, "failed_share": 0.5, "severity": "medium"},
    "cloud-launch-storm": {"attempts": 50, "window_s": 3600, "refused_share": 0.5, "severity": "medium",
                           "regions": 3, "severity_with_regions": "high"},
    **web_behaviour.DEFAULTS,
    "dns-ptr-sweep": {"lookups": 100, "window_s": 600, "severity": "medium"},
    # Splunk-style risk adding: low "anomaly" signals (whoami, a cron edit, a hidden
    # file) are noise alone; several DIFFERENT ones on one host within the hour are an
    # operator working the box.
    "suspicious-burst": {"distinct": 3, "window_s": 3600, "severity": "medium"},
    "ad-acl-change": {"severity": "medium"},
    "kerberos-ticket-burst": {"services": 10, "window_s": 600, "severity": "medium"},
    "kerberos-user-enum": {"names": 10, "window_s": 600, "severity": "medium"},
    "ad-account-abuse": {"severity": "high"},
    "m365-persistence": {},
    "dns-tunnel": {"subdomains": 100, "window_s": 3600, "long_label": 40, "long_queries": 20,
                   "severity": "medium"},
}

_FAIL = re.compile(r"\b(fail(ed|ure|s)?|denied|deny|invalid|reject(ed)?|bad (password|credentials)|wrong|"
                   r"incorrect|unauthori[sz]ed|locked|lockout|not authenticated|authentication error|"
                   r"invalid_credentials|verification_error|fraud|timeout|timed out|4625|4771|4776|50126|50053|"
                   r"50055|50057|50074|50076|50079|50158|500121)\b", re.I)
_OK = re.compile(r"\b(success(ful(ly)?)?|succeeded|accepted|granted|approved|allowed|logged on|logon success|"
                 r"4624|session opened)\b", re.I)
_MFA = re.compile(r"\b(mfa|2fa|multi.?factor|push|verify|verification|duo|authenticator|otp|factor)\b", re.I)
_AUTH = re.compile(r"\b(log ?(in|on)|sign.?in|auth|authenticat\w*|password|session[ .]start|credential|sso|"
                   r"mfa|4624|4625|4771|4776)\b", re.I)
# MFA wording is a sign-in signal too -- but only these phrases: a bare "push"
# is also "git push".
_MFA_AUTH = re.compile(r"\b(mfa|2fa|multi.?factor|factor|push verification|verify push|verification push|"
                       r"otp|authenticator|duo push)\b", re.I)
# "for jdoe/Active Directory from 1.2.3.4": an SSL VPN gateway names the realm after the user.
_TEXT_AUTH = re.compile(r"(?:for|user)\s+(?:invalid user\s+)?([A-Za-z0-9._@\\$-]{1,64})(?:/[\w -]{1,64})?\s+from\s+"
                        r"((?:\d{1,3}\.){3}\d{1,3})", re.I)
# sshd writes the name as the visitor typed it: "for invalid user x from 1.1.1.1 port 22 ssh2 from 203.0.113.9
# port 51235 ssh2". Only the last address is true. The words of a disconnect are the visitor's own too.
_SSHD = r"(?:^|\bsshd(?:-session|-auth)?(?:\[\d+\])?:\s+)"
_TEXT_SSHD = re.compile(_SSHD + r"(?:Failed \S+ for (?:invalid user )?|Invalid user )(.*) from ([\da-fA-F:.]+) port \d+(?: ssh2)?\s*$")
_TEXT_BYE = re.compile(_SSHD + r"Received disconnect from ")
# Cisco ASA 113005 / 113004: "AAA user authentication Rejected : ... : user = jdoe : user IP = 1.2.3.4"
_TEXT_AAA = re.compile(r"user\s*=\s*([A-Za-z0-9._@\\$-]{1,64})\s*:\s*user IP\s*=\s*((?:\d{1,3}\.){3}\d{1,3})", re.I)
# VPN gateways: "User jdoe - Client_ip 1.2.3.4", "User <jdoe> IP <1.2.3.4>",
# "for user 'jdoe'. Reason: ... From: 1.2.3.4", "[user: admin] [Source: 1.2.3.4]"
_TEXT_VPN = re.compile(r"\buser:?\s+[<'\[]?(?!agent\b|authentication\b|name\b|login\b|is\b)([A-Za-z0-9._@\\$-]{1,64})[>'\]]?.{0,200}?"
                       r"(?:\bclient_ip|\bIP|\bfrom:|\[Source:)\s+<?((?:\d{1,3}\.){3}\d{1,3})", re.I)
# Cisco ASA 605004 / 605005: 'Login denied from 1.2.3.4/50123 to outside:5.6.7.8/https for user "admin"'
# Cisco Meraki: "Peer IP=1.2.3.4 Peer port=47992 AAA[9]: Authentication failed for user[jdoe]"
_TEXT_ADMIN = re.compile(r'''(?:\bfrom\s+|\bPeer IP=)((?:\d{1,3}\.){3}\d{1,3})(?:/\d+)? .{1,100}? for user ?["\[]([^"\]]{1,64})["\]]''', re.I)
# PAM: "authentication failure; logname= uid=0 ... rhost=1.2.3.4  user=root"
_TEXT_PAM = re.compile(r"rhost=((?:\d{1,3}\.){3}\d{1,3})(?:\s+user=([A-Za-z0-9._@\\$-]{1,64}))?", re.I)
# Where a row keeps the line of the device: free text, PAN-OS, a search result of Splunk, Sentinel, Elastic
_LINE_KEYS = ("text", "_line", "_raw", "SyslogMessage", "event.original", "description")
_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_KUBE_KEYS = ("apiVersion", "k8s.audit.apiVersion", "kubernetes.audit.apiVersion", "protoPayload.serviceName",
              "_source.k8s.audit.apiVersion", "_source.kubernetes.audit.apiVersion")      # as Elasticsearch exports them
_OUTCOME_KEYS = ("outcome", "result", "status", "resulttype", "errorcode", "action", "disposition",
                 "reason", "eventid", "eventtype", "type", "message", "displaymessage")


@functools.lru_cache(100_000, typed=True)
def _letters(col) -> str:
    """A column's name, letters only. Remembered per column, not per set of columns: nested
    JSON gives nearly every row its own set."""
    return re.sub(r"[^a-z]", "", str(col).lower())


def _outcome_text(n, raw) -> str:
    bits = [str(n.get(k) or "") for k in ("action", "rule", "message")]
    if isinstance(raw, dict):
        for k, v in raw.items():
            if not isinstance(v, (dict, list)) and _letters(k).endswith(_OUTCOME_KEYS):
                bits.append(f"{k}={v}")
        if "text" in raw or "_line" in raw:
            bits.append(str(raw.get("text") or raw.get("_line")))
    # "login_failure", "user.session.start": separators, or \b never sees the words
    return re.sub(r"[_.]", " ", " ".join(bits))


# Entra codes that are a step of a normal sign-in, not a refused one: the session or token ran
# out, "stay signed in?", pick an account, register or renew something, consent is needed. A busy
# tenant writes thousands a day, and ten of them for one person read as a brute force. (The MFA
# codes 50074 / 50076 / 500121 stay: a prompt that was not answered is what MFA fatigue is made of.)
_ENTRA_STEP = {"16000", "16001", "16003", "50058", "50072", "50078", "50079", "50097", "50125", "50127", "50129",
               "50132", "50133", "50140", "50143", "50173", "50199", "50207", "51006", "65001", "70008", "70043",
               "70044", "81010", "81012", "81014", "90014", "700081", "700082", "700084"}


def _entra_outcome(raw):
    """Entra / Azure AD: errorCode / ResultType 0 = success, "step" for a step of a normal
    sign-in, anything else failure. Microsoft 365 calls the code ErrorNumber."""
    if not isinstance(raw, dict):
        return None
    for k, v in raw.items():
        lk = _letters(k)
        if lk.endswith(("errorcode", "errornumber")) or lk == "resulttype":
            s = str(v).strip()
            if s.isdigit():
                return "ok" if s == "0" else "step" if s in _ENTRA_STEP else "fail"
    return "fail" if raw.get("Operation") == "UserLoginFailed" else "ok" if raw.get("Operation") == "UserLoggedIn" else None


# Windows events say what they are by ID. Read by words, a Sysmon registry write
# from mmc.exe and an Event 69 "failed" were brute forces on a benign DC.
_WIN_LOGON = {"4624": "ok", "4625": "fail", "4648": "ok", "4768": None, "4771": "fail", "4776": None,
              "528": "ok", "529": "fail", "530": "fail", "531": "fail", "532": "fail", "533": "fail",
              "534": "fail", "535": "fail", "536": "fail", "537": "fail", "539": "fail", "540": "ok"}


def _windows_event(raw):
    return isinstance(raw, dict) and raw.get("EventID") not in (None, "") and \
        any(raw.get(k) for k in ("Channel", "Provider", "SourceName", "ProviderName"))


# A file or a sheet that says what its rows are: "signins.csv", "Failed logons.xlsx".
_ABOUT_AUTH = re.compile(r"(?i)(?<![a-z])(sign|log|failed)[ _-]?(in|on)s?(?![a-z])|authentications?(?![a-z])")


def auth_event(r, is_auth=False):
    """(ts, user, src_ip, outcome, mfa) when the row is an authentication, else None.
    `is_auth`: the file's name says that its rows are sign-ins."""
    n, raw = r.get("n") or {}, r.get("raw") or {}
    ts = n.get("ts")
    if not ts:
        return None
    if n.get("db"):                                      # db_log.py: a statement with "auth" and "invalid" is no sign-in
        said = str(n.get("action") or "")
        if not n.get("user") or not said.startswith("login "):
            return None
        return ts, str(n["user"]).lower(), n.get("src_ip"), "ok" if said == "login succeeded" else "fail", False
    if _windows_event(raw):
        eid = str(raw.get("EventID")).strip()
        if eid not in _WIN_LOGON:
            return None
        user = raw.get("TargetUserName") or n.get("user")
        if not user or str(user).endswith("$"):          # a machine account's logon
            return None
        outcome = _WIN_LOGON[eid]
        if eid in ("4768", "4771", "4776"):              # the status says -- and only a WRONG
            st = str(raw.get("Status") or raw.get("ResultCode") or "0x0").lower()   # PASSWORD is a failure
            if st in ("0x0", "0", ""):
                outcome = "ok" if eid != "4771" else None
            elif st in ("0x18", "0xc000006a"):
                outcome = "fail"
            else:                                        # 0x6 / 0xc0000064: no such account --
                return None                              # enumeration (kerberos-user-enum), not a guess
            if outcome is None:
                return None
        src = n.get("src_ip") or raw.get("IpAddress")
        src = None if str(src) in ("-", "::1", "127.0.0.1", "") else src
        return ts, str(user).lower(), src, outcome, False
    if str(raw.get("eventSource") or "signin.").endswith(".amazonaws.com") and "signin." not in raw["eventSource"]:
        return None                                      # CloudTrail: a refused API call is no failed sign-in
    if any(str(raw.get(k) or "").startswith(("audit.k8s.io/", "k8s.io")) for k in _KUBE_KEYS):
        return None                                      # Kubernetes audit log: the same
    user, src = n.get("user") or (n.get("users") or [None])[0], n.get("src_ip")
    phrase = False                     # user + source read from a sign-in phrase in free text
    line = next((str(raw[k]) for k in _LINE_KEYS if raw.get(k)), "") if isinstance(raw, dict) else ""
    if (not user or not src) and line:
        m = _TEXT_SSHD.search(line)
        if not m and _TEXT_BYE.search(line):
            return None
        m = m or _TEXT_AUTH.search(line) or _TEXT_AAA.search(line) or _TEXT_VPN.search(line)
        a = None if m else _TEXT_ADMIN.search(line)
        if m or a:
            # The address of the phrase, not the first one of the line: that is the gateway's own.
            user, src, phrase = user or (m.group(1) if m else a.group(2)), m.group(2) if m else a.group(1), True
        else:
            m = _TEXT_PAM.search(line)
            if m:
                src, user, phrase = src or m.group(1), user or m.group(2) or "(unknown)", True
    if not user and isinstance(raw, dict) and str(raw.get("status", "")).lower() in ("success", "failure") \
            and any(str(raw.get(k, "")).startswith("SSH-") for k in ("client", "server")):
        user, phrase = "(any account)", True       # Zeek ssh.log: the outcome, never the account
    if not user:
        return None
    outcome = _entra_outcome(raw)
    if outcome == "step":
        return None
    text = _outcome_text(n, raw) + (" " + line if phrase else "")
    if outcome is None:
        if _FAIL.search(text):
            outcome = "fail"
        elif _OK.search(text):
            outcome = "ok"
        else:
            return None
    # A sign-in has to SAY it is one. A user, a failure word and an address are
    # not enough: a proxy line "TCP_DENIED/407 ... someone@hotmail.com" is a
    # normal authentication challenge, and 36 of them read as a brute force.
    if not (is_auth or phrase or _AUTH.search(text) or _MFA_AUTH.search(text) or _entra_outcome(raw) is not None):
        return None
    return ts, str(user).lower(), src, outcome, bool(_MFA.search(text))


def _t(ts):
    d = keys.to_utc_dt(ts)
    return d.timestamp() if d else None


def _row(rule_id, title, sev, members, n_extra, summary):
    """One detection row standing for many raw rows."""
    tss = sorted(m[0] for m in members if m[0])
    first, last = (tss[0], tss[-1]) if tss else (None, None)
    n = {"ts": first, "severity": sev, "rule": title, "detected_by": [f"behaviour: {rule_id}"],
         "message": summary, **{k: v for k, v in n_extra.items() if v}}
    if last != first:
        n["until"] = last                                  # a case window that begins between the two still shows it
    raw = {"behaviour": rule_id, "summary": summary, "first": first, "last": last, "count": len(members),
           "example_rows": sorted({m[-1] for m in members})[:10]}
    return {"n": n, "raw": raw}


def _windows(items, window_s):
    """[(t, item)] -> the densest window of each episode. An episode ends where
    nothing happens for longer than the window, so one attack is one detection,
    and the same pattern a day later is another."""
    items = sorted(items, key=lambda x: x[0])
    eps, cur = [], []
    for it in items:
        if cur and it[0] - cur[-1][0] > window_s:
            eps.append(cur)
            cur = []
        cur.append(it)
    if cur:
        eps.append(cur)
    out = []
    for ep in eps:
        start, best = 0, (0, 0)
        for end in range(len(ep)):
            while ep[end][0] - ep[start][0] > window_s:
                start += 1
            if end - start + 1 > best[1] - best[0]:
                best = (start, end + 1)
        out.append(ep[best[0]:best[1]])
    return out


def _densest(items, window_s, key, need):
    """(distinct, window) -- the time window (<= window_s) holding the most
    DISTINCT key(item) values, if it reaches `need`; else None. Incremental
    counts as the window slides: linear. (Rebuilding a set at every step was
    quadratic -- a scanner's 50k requests took minutes.)"""
    items = sorted(items, key=lambda x: x[0])
    counts: dict = {}
    start, best = 0, None
    for end, it in enumerate(items):
        k = key(it)
        counts[k] = counts.get(k, 0) + 1
        while it[0] - items[start][0] > window_s:
            old = key(items[start])
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            start += 1
        if len(counts) >= need and (best is None or len(counts) > best[0]):
            best = (len(counts), items[start:end + 1])
    return best


# -- the rules ------------------------------------------------------------------------
def brute_force(auth, p, spray_srcs=()):
    """Many failures for one account from one source; worse when a success follows.
    A source already named in a password spray raises no PLAIN brute force (the
    same burst, counted once) -- but always a brute force that ended in a success."""
    out = []
    groups: dict = {}
    for a in auth:
        groups.setdefault((a[1], a[2]), []).append(a)
    for (user, src), evs in groups.items():
        fails = [(_t(e[0]), e) for e in evs if e[3] == "fail" and _t(e[0]) is not None]
        oks = sorted(_t(e[0]) for e in evs if e[3] == "ok" and _t(e[0]) is not None)
        for win in _windows(fails, p["window_s"]):
            if len(win) < p["failures"]:
                continue
            end = win[-1][0]
            won = next((t for t in oks if end - p["window_s"] <= t <= end + p["success_within_s"]
                        and t >= win[0][0]), None)
            if won is None and src in spray_srcs:
                continue
            members = [w[1] for w in win]
            who = f"{user}" + (f" from {src}" if src else "")
            if won is not None:
                title, sev = "Brute force then success", p["severity_with_success"]
            else:
                title, sev = "Brute force", p["severity"]
            out.append(_row("brute-force", title, sev, members, {"user": user, "src_ip": src},
                            f"{len(members)} failed sign-ins for {who}"
                            + (" followed by a successful one" if won is not None else "")))
    return _another_account(_one_per_source(out, p["period_s"]), auth, p)


def _another_account(found, auth, p):
    """An address that only guessed, at two accounts or more, and then signed in with one more. The address of
    an office also has a colleague who gets in, but that address signs in before its ten failures, not after."""
    seen: dict = {}
    for a in auth:
        if a[2] and _t(a[0]) is not None:
            seen.setdefault(a[2], []).append((_t(a[0]), a[3], a[1]))
    done = set()
    for f in reversed(found):                              # the last burst before the sign-in
        n, raw = f["n"], f["raw"]
        if not n.get("src_ip") or n["src_ip"] in done:
            continue
        evs = sorted(seen[n["src_ip"]], key=lambda e: e[0])
        i = next((i for i, e in enumerate(evs) if e[1] == "ok"), None)
        if i is None or i < p["failures"] or len({e[2] for e in evs[:i]}) < 2 \
                or evs[i][0] < _t(raw["first"]) or evs[i][0] - evs[i - 1][0] > p["period_s"]:
            continue
        done.add(n["src_ip"])
        if "success" in n["rule"]:
            continue
        user = evs[i][2]
        n.update(rule="Brute force then success", severity=p["severity_with_success"],
                 users=sorted({*(n.get("users") or [n.pop("user", None)]), user} - {None})[:50],
                 message=n["message"] + f", then a successful one for {user}")
        raw.update(summary=n["message"], success_for=[user])
    return found


def _one_per_source(found, period_s):
    """One address that tries seven accounts, or that comes back every twenty minutes, is one attack: its
    findings become one, until nothing happens for longer than the period."""
    out, last = [], {}
    for f in sorted(found, key=lambda f: _t(f["raw"]["first"])):
        n, raw = f["n"], f["raw"]
        key = n.get("src_ip") or ("", n.get("user"))
        p = last.get(key)
        if p is None or _t(raw["first"]) - _t(p["raw"]["last"]) > period_s:
            last[key] = f
            out.append(f)
            continue
        pn, praw = p["n"], p["raw"]
        for x in (p, f):                                   # who got in, before the two are one
            if "success" in x["n"]["rule"]:
                x["raw"].setdefault("success_for", [x["n"].get("user")])
        users = sorted({*(pn.get("users") or [pn.get("user")]), n.get("user")} - {None})
        won = sorted({*praw.get("success_for", ()), *raw.get("success_for", ())} - {None})
        if n["rule"] != pn["rule"] and won:
            pn.update(rule="Brute force then success", severity=max(pn["severity"], n["severity"], key=_SEVERITIES.index))
        praw.update(count=praw["count"] + raw["count"], last=max(praw["last"], raw["last"]),
                    example_rows=sorted({*praw["example_rows"], *raw["example_rows"]})[:10])
        if praw["last"] != praw["first"]:
            pn["until"] = praw["last"]
        if won:
            praw["success_for"] = won
        src = n.get("src_ip")
        if raw["behaviour"] == "web-login-brute-force":
            text = f"{src} posted {praw['count']} times to sign-in pages"
        else:
            if len(users) > 1:
                pn.pop("user", None)
                pn["users"] = users[:50]
            text = f"{praw['count']} failed sign-ins for " + (users[0] if len(users) == 1 else f"{len(users)} accounts") \
                + (f" from {src}" if src else "") + (f", then a successful one for {', '.join(won[:5])}" if won else "")
        pn["message"] = praw["summary"] = text
    return out


_SEVERITIES = ["informational", "low", "medium", "high", "critical"]


def password_spray(auth, p):
    """One source failing against many different accounts."""
    out = []
    groups: dict = {}
    for a in auth:
        if a[2] and a[3] == "fail" and _t(a[0]) is not None:
            groups.setdefault(a[2], []).append((_t(a[0]), a))
    for src, items in groups.items():
        best = _densest(items, p["window_s"], lambda i: i[1][1], p["users"])
        if best:
            members = [i[1] for i in best[1]]
            out.append(_row("password-spray", "Password spray", p["severity"], members,
                            {"src_ip": src, "users": sorted({m[1] for m in members})[:50]},
                            f"{src} failed against {best[0]} different accounts"))
    return out


def distributed_spray(auth, p, spray_srcs=()):
    """A spray spread over many addresses (one guess per account per IP), which the
    per-source rule cannot see. Counted are only UNRECOVERED failures -- an account
    whose failure is not followed by its own success -- so a busy morning of typos,
    each followed by a good login, stays quiet."""
    oks: dict = {}
    for a in auth:
        if a[3] == "ok" and _t(a[0]) is not None:
            oks.setdefault(a[1], []).append(_t(a[0]))
    fails = []
    for a in auth:
        t = _t(a[0])
        if a[3] != "fail" or t is None or a[2] in spray_srcs:
            continue
        if any(t <= o <= t + p["recover_s"] for o in oks.get(a[1], ())):
            continue                                       # the owner got in: a typo
        fails.append((t, a))
    out = []
    for win in _windows(fails, p["window_s"]):
        users = {w[1][1] for w in win}
        srcs = {w[1][2] for w in win if w[1][2]}
        named = [s for s in sorted(srcs) if server_log.shared_address(s) != "cdn"]
        if len(users) >= p["users"] and len(srcs) >= p["sources"]:
            members = [w[1] for w in win]
            out.append(_row("distributed-spray", "Distributed password spray", p["severity"], members,
                            {"users": sorted(users)[:50], "ips": named[:50]},
                            f"{len(users)} accounts failed without a later success, from {len(srcs)} addresses"))
    return out


def mfa_fatigue(auth, p):
    """Repeated MFA prompts denied or left to time out for one account."""
    out = []
    groups: dict = {}
    for a in auth:
        if a[4]:
            groups.setdefault(a[1], []).append(a)
    for user, evs in groups.items():
        den = [(_t(e[0]), e) for e in evs if e[3] == "fail" and _t(e[0]) is not None]
        oks = sorted(_t(e[0]) for e in evs if e[3] == "ok" and _t(e[0]) is not None)
        for win in _windows(den, p["window_s"]):
            if len(win) < p["denials"]:
                continue
            won = next((t for t in oks if win[0][0] <= t <= win[-1][0] + p["window_s"]), None)
            members = [w[1] for w in win]
            out.append(_row("mfa-fatigue", "MFA fatigue" + (" then approved" if won else ""),
                            p["severity_with_success"] if won else p["severity"], members, {"user": user},
                            f"{len(members)} MFA prompts denied or unanswered for {user}"
                            + (", then one approved" if won else "")))
    return out


_FAILED_STATE = re.compile(r"^(S0|REJ|RSTOS0|RSTRH|SH|SHR|OTH)$")      # Zeek conn_state: never answered
# Letter boundaries, not \b: iptables prefixes read "DROP_INPUT" / "REJECT_FWD".
_FAILED_ACTION = re.compile(r"(?<![a-z])(deny|denied|drop(ped)?|reject(ed)?|block(ed)?|reset)(?![a-z])", re.I)


def _failed(n, raw):
    """A connection that never got through (unanswered, refused, dropped)."""
    st = str((raw or {}).get("conn_state") or "")
    if st:
        return bool(_FAILED_STATE.match(st))
    # No action column: an iptables/netfilter line says it in its log prefix.
    act = n.get("action") or (raw or {}).get("syslog_header") or ""
    return bool(_FAILED_ACTION.search(str(act)))


def _no_peer(ip):
    """Multicast / broadcast / unspecified: no host on the other end (LLMNR from
    224.0.0.252 to svchost read as a port scan on a benign DC)."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
        return a.is_multicast or a.is_unspecified or str(a) == "255.255.255.255"
    except ValueError:
        return False


def _flows(rows):
    for i, r in enumerate(rows):
        n = r.get("n") or {}
        t = _t(n.get("ts"))
        if t is not None and n.get("src_ip") and (n.get("dst_ip") or n.get("domain")) \
                and n.get("src_ip") != n.get("dst_ip") and not _no_peer(n.get("src_ip")) \
                and not _no_peer(n.get("dst_ip")):
            yield t, n.get("src_ip"), n.get("dst_ip"), n.get("dst_port"), n.get("domain"), n.get("ts"), i, \
                _failed(n, r.get("raw"))


def _public(ip):
    return bool(ip) and keys.classify_indicator(ip) == "ip"


def outbound_flood(flows, p):
    """One source hammering one destination across the network edge: a host in
    a DDoS (or the victim of one). Internal-to-internal is left out -- a proxy
    or load balancer talks to its backends that way all day."""
    groups: dict = {}
    for f in flows:
        if f[2] and (_public(f[1]) != _public(f[2])):
            groups.setdefault((f[1], f[2]), []).append(f)
    out = []
    for (src, dst), items in groups.items():
        if len(items) < p["connections"]:
            continue
        win = max(_windows([(i[0], i) for i in items], p["window_s"]), key=len)
        if len(win) >= p["connections"]:
            members = [(w[1][5], w[1][6]) for w in win]
            out.append(_row("outbound-flood", "Connection flood", p["severity"], members,
                            {"src_ip": src, "dst_ip": dst},
                            f"{src} opened {len(win):,} connections to {dst} within {p['window_s']}s"))
    return out


def c2_retry(flows, p, flood_pairs=()):
    """A host trying the same outside address and port again and again, mostly
    without an answer: malware retrying its command server."""
    groups: dict = {}
    for f in flows:
        if f[2] and f[3] and _public(f[2]) and not _public(f[1]):
            groups.setdefault((f[1], f[2], f[3]), []).append(f)
    out = []
    for (src, dst, port), items in groups.items():
        if len(items) < p["attempts"] or (src, dst) in flood_pairs:    # a flood is not a retry
            continue
        win = max(_windows([(i[0], i) for i in items], p["window_s"]), key=len)
        failed = sum(1 for w in win if w[1][7])
        if len(win) >= p["attempts"] and failed >= p["failed_share"] * len(win):
            members = [(w[1][5], w[1][6]) for w in win]
            out.append(_row("c2-retry", "Repeated failed connections to an outside host", p["severity"], members,
                            {"src_ip": src, "dst_ip": dst, "dst_port": port},
                            f"{src} tried {dst}:{port} {len(win):,} times within {p['window_s'] // 60} min, "
                            f"{failed:,} without an answer"))
    return out


_LAUNCH = {"RunInstances", "CreateFleet", "RequestSpotInstances", "RequestSpotFleet"}


def cloud_launch_storm(rows, p):
    """One AWS identity that asks for machines again and again while AWS mostly refuses:
    stolen keys used for cryptocurrency mining meet the quotas of the account. A scaling
    group of the customer meets a quota too, but there an AWS service makes the call."""
    groups: dict = {}
    for i, r in enumerate(rows):
        raw, n = r.get("raw") or {}, r["n"]
        if raw.get("eventName") in _LAUNCH and not str(raw.get("userIdentity.invokedBy") or "").endswith(".amazonaws.com"):
            t = _t(n.get("ts"))
            if t and n.get("user"):
                groups.setdefault((n["user"], n.get("src_ip")), []).append((t, (n["ts"], raw, i)))
    out = []
    for (user, src), items in groups.items():
        win = max(_windows(items, p["window_s"]), key=len)
        refused = sum(1 for _, (_, raw, _) in win if raw.get("errorCode"))
        if len(win) < p["attempts"] or refused < p["refused_share"] * len(win):
            continue
        regions = {raw.get("awsRegion") for _, (_, raw, _) in win} - {None}
        out.append(_row("cloud-launch-storm", "Mass start of cloud machines, mostly refused",
                        p["severity_with_regions"] if len(regions) >= p["regions"] else p["severity"],
                        [(ts, i) for _, (ts, _, i) in win], {"user": user, "src_ip": src},
                        f"{user} asked for new cloud machines {len(win):,} times within {p['window_s'] // 60} min in "
                        f"{len(regions) or 1} region(s), {refused:,} refused"))
    return out


def inbound_remote_admin(flows, p):
    """An outside address getting an answer from RDP / SMB / WinRM / VNC / RPC /
    Telnet on an internal host. One row per exposed service, not per source, so
    internet-wide scanning of it reads as one finding."""
    ports = {int(x) for x in p["ports"]}
    groups: dict = {}
    for f in flows:
        try:
            port = int(f[3])
        except (TypeError, ValueError):
            continue
        if port in ports and not f[7] and _public(f[1]) and f[2] and not _public(f[2]) \
                and _IPV4.fullmatch(str(f[2])):
            groups.setdefault((f[2], port), []).append(f)
    out = []
    for (dst, port), items in groups.items():
        srcs = sorted({i[1] for i in items})
        members = [(i[5], i[6]) for i in items]
        out.append(_row("inbound-remote-admin", "Remote admin service reached from the internet", p["severity"],
                        members, {"src_ip": srcs[0] if len(srcs) == 1 else None, "dst_ip": dst, "dst_port": port,
                                  "ips": srcs[:20]},
                        f"{dst}:{port} answered {len(items):,} connection(s) from {len(srcs)} outside "
                        f"address(es): {', '.join(srcs[:5])}{' …' if len(srcs) > 5 else ''}"))
    return out


def port_scan(flows, p):
    out = []
    groups: dict = {}
    for f in flows:
        if f[2] and f[3]:
            groups.setdefault((f[1], f[2]), []).append(f)
    for (src, dst), items in groups.items():
        best = _densest(items, p["window_s"], lambda i: i[3], p["ports"])
        if best:
            members = [(i[5], i[6]) for i in best[1]]
            out.append(_row("port-scan", "Port scan", p["severity"], members,
                            {"src_ip": src, "dst_ip": dst}, f"{src} reached {best[0]} different ports on {dst}"))
    return out


def host_sweep(flows, p):
    out = []
    groups: dict = {}
    for f in flows:
        # Lateral only: one workstation reaches dozens of PUBLIC addresses on 443
        # in minutes just by browsing; sweeping the internal network is the signal.
        if f[2] and f[3] and keys.classify_indicator(f[2]) != "ip" and _IPV4.fullmatch(str(f[2])):
            groups.setdefault((f[1], f[3]), []).append(f)
    for (src, port), items in groups.items():
        best = _densest(items, p["window_s"], lambda i: i[2], p["hosts"])
        if best:
            members = [(i[5], i[6]) for i in best[1]]
            out.append(_row("host-sweep", "Host sweep", p["severity"], members,
                            {"src_ip": src, "dst_port": port}, f"{src} reached {best[0]} different hosts on port {port}"))
    return out


def beaconing(flows, p):
    """Regular connections to one PUBLIC destination: the interval between them
    barely varies (jitter = stdev / mean)."""
    out = []
    groups: dict = {}
    for f in flows:
        dest = f[4] if f[4] and keys.classify_indicator(f[4]) == "domain" else \
            f[2] if f[2] and keys.classify_indicator(f[2]) == "ip" else None
        if dest and not _public(f[1]):                     # a web visitor that is blocked at a regular pace is no beacon
            groups.setdefault((f[1], dest), []).append(f)
    for (src, dest), items in groups.items():
        if len(items) < p["connections"]:
            continue
        ts = sorted({i[0] for i in items})
        if len(ts) < p["connections"] or ts[-1] - ts[0] < p["min_span_s"]:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = statistics.mean(gaps)
        if not (p["min_interval_s"] <= mean <= p["max_interval_s"]):
            continue
        jitter = statistics.pstdev(gaps) / mean if mean else 1
        if jitter > p["max_jitter"]:
            continue
        members = [(i[5], i[6]) for i in items]
        out.append(_row("beaconing", "Beaconing", p["severity"], members,
                        {"src_ip": src, "dst_ip": dest if keys.classify_indicator(dest) == "ip" else None,
                         "domain": dest if keys.classify_indicator(dest) == "domain" else None},
                        f"{len(ts)} connections from {src} to {dest} every ~{mean:.0f}s (jitter {jitter:.2f}) "
                        f"over {(ts[-1] - ts[0]) / 60:.0f} min"))
    return out


def _entropy(s):
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(v / len(s) * math.log2(v / len(s)) for v in counts.values())


def dns_tunnel(rows, p):
    """Many distinct subdomains, or long random-looking labels, under one domain."""
    out = []
    groups: dict = {}
    for i, r in enumerate(rows):
        n = r.get("n") or {}
        names = [n.get("domain")] + list(n.get("domains") or [])
        t = _t(n.get("ts"))
        for d in names:
            if not d or t is None or d.count(".") < 2 or d.lower().rstrip(".").endswith(".arpa"):
                continue                           # reverse lookups are dns-ptr-sweep's, never a tunnel
            labels = d.lower().rstrip(".").split(".")
            base = ".".join(labels[-2:])
            groups.setdefault(base, []).append((t, labels[0], n.get("ts"), i, n.get("src_ip")))
    for base, items in groups.items():
        best = _densest(items, p["window_s"], lambda i: i[1], p["subdomains"])
        long_q = [i for i in items if len(i[1]) >= p["long_label"] and _entropy(i[1]) >= 3.5]
        if best or len(long_q) >= p["long_queries"]:
            members = [(i[2], i[3]) for i in (best[1] if best else long_q)]
            src = next((i[4] for i in items if i[4]), None)
            why = (f"{best[0]} different subdomains of {base}" if best else
                   f"{len(long_q)} queries with long random labels under {base}")
            out.append(_row("dns-tunnel", "Possible DNS tunnelling", p["severity"], members,
                            {"domain": base, "src_ip": src}, why))
    return out


def dns_ptr_sweep(rows, p):
    """One source resolving many different addresses back to names: mapping the
    network (reconnaissance), not a client resolving what it talks to."""
    groups: dict = {}
    for i, r in enumerate(rows):
        n = r.get("n") or {}
        t = _t(n.get("ts"))
        for d in [n.get("domain")] + list(n.get("domains") or []):
            if d and t is not None and str(d).lower().rstrip(".").endswith((".in-addr.arpa", ".ip6.arpa")):
                groups.setdefault(n.get("src_ip") or "?", []).append((t, str(d).lower(), n.get("ts"), i))
    out = []
    for src, items in groups.items():
        best = _densest(items, p["window_s"], lambda i: i[1], p["lookups"])
        if best:
            out.append(_row("dns-ptr-sweep", "Reverse DNS sweep", p["severity"], [(i[2], i[3]) for i in best[1]],
                            {"src_ip": None if src == "?" else src},
                            f"{src} resolved {best[0]} different addresses back to names"))
    return out


# -- Active Directory permission changes (Security 5136 on nTSecurityDescriptor) --------
# A change logs the old descriptor (%%14675, value deleted) and the new (%%14674,
# value added) under one OpCorrelationID; what the attacker ADDED is the diff.
_ACE = re.compile(r"\(([^()]*)\)")
_CONTROL = re.compile(r"GA|WD|WO")                       # full control / write DACL / write owner
_ADMIN_SIDS = {"DA", "EA", "BA", "SY", "AO", "SO", "PO", "CA", "ED", "DD", "RS", "ER", "CO", "PS", "RU",
               "NO", "BO", "SA"}


def _trustee_is_admin(sid):
    s = str(sid).upper()
    if s in _ADMIN_SIDS or s.startswith("S-1-5-32-") or s in ("S-1-5-18", "S-1-5-9"):
        return True
    m = re.search(r"-(\d+)$", s)
    return bool(s.startswith("S-1-5-21-") and m and int(m.group(1)) < 1000)   # 500 admin, 512 DA, 519 EA...


def _rid(sid):
    m = re.search(r"^S-1-5-21-[\d-]+-(\d+)$", str(sid or "").strip())
    return int(m.group(1)) if m else None


def _same(a, b):
    a, b = str(a or "").strip().lower(), str(b or "").strip().lower()
    return bool(a) and a not in ("-", "s-1-0-0") and a == b


def ad_account_abuse(rows, p):
    """One event each, never normal:
    - an account adds ITSELF to a group (4728 / 4732 / 4756: member = subject);
    - an account sets its OWN UPN to a bare name (4738, no "@"): ResetNightmare /
      certificate-mapping spoofing, the UPN then names another account;
    - another account changes the built-in Administrator's password (4723, RID 500)."""
    out = []
    for i, r in enumerate(rows):
        raw = r.get("raw") or {}
        eid = str(raw.get("EventID") or raw.get("EventCode") or "")
        if eid not in ("4728", "4732", "4756", "4738", "4723"):
            continue
        subj, n = raw.get("SubjectUserName"), r.get("n") or {}
        title = None
        if eid in ("4728", "4732", "4756"):
            cn = re.match(r"\s*CN=([^,]+)", str(raw.get("MemberName") or ""), re.I)
            if _same(raw.get("MemberSid"), raw.get("SubjectUserSid")) or (cn and _same(cn.group(1), subj)):
                title = "Account added itself to a group"
                why = f"{subj} added itself to {raw.get('TargetUserName')}"
        elif eid == "4738":
            upn = str(raw.get("UserPrincipalName") or "").strip()
            if _same(raw.get("SubjectUserSid"), raw.get("TargetSid")) and upn and "@" not in upn \
                    and upn not in ("-", "%%1793"):
                title = "Account set its own UPN to another name"
                why = f"{subj} set its own userPrincipalName to '{upn}'"
        elif _rid(raw.get("TargetSid")) == 500 and _rid(raw.get("SubjectUserSid")) not in (None, 500):
            title = "Built-in Administrator password changed by another account"
            why = f"{subj} changed the password of {raw.get('TargetUserName')} (RID 500)"
        if title:
            out.append(_row("ad-account-abuse", title, p["severity"], [(n.get("ts"), i)],
                            {"user": subj, "host": raw.get("Computer") or n.get("host")}, why))
    return out


# Application permissions that hand over the tenant or every mailbox (Microsoft's ids).
_M365_PRIV = {"dc890d15-9560-4a4c-9b7f-a736ec74ec40": "full_access_as_app (Exchange, every mailbox)",
              "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": "Application.ReadWrite.All (Graph)",
              "06b708a9-e830-4db3-a914-8e69da51d44f": "AppRoleAssignment.ReadWrite.All (Graph)",
              "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory (Graph)"}


_M365_OPS = {"Update application", "Add application", "Update company settings", "Update authorization policy",
             "Update user", "Consent to application"}


def m365_persistence(rows, p):
    """What an attacker changes in a Microsoft 365 tenant to stay, read from the audit
    record's old and new value (ModifiedProperties), so only what this change ADDED:
    - a privileged API permission added to an application (high);
    - protection against consent to risky apps turned off (high);
    - an MFA method added to an account (medium: also a user enrolling a new phone);
    - a consent to an application Microsoft rated risky, blocked (medium);
    - an ImmutableId (SourceAnchor) set on an account: a federated identity can sign in as it (high).
    O365 audit (ModifiedProperties) and Entra audit (targetResources.modifiedProperties) alike."""
    from .external_logs import rule_fields
    out = []
    for i, r in enumerate(rows):
        raw = r.get("raw") or {}
        # O365 Management Activity ("Update user.") or Entra audit ("Update user").
        op = str(raw.get("Operation") or raw.get("operationName") or raw.get("properties.operationName")
                 or "").rstrip(".")
        if op not in _M365_OPS:
            continue
        mp = {k.rsplit("odifiedProperties.", 1)[1]: str(v) for k, v in rule_fields(raw).items()
              if "odifiedProperties." in k}
        hits = []
        if op in ("Update application", "Add application"):
            new, old = mp.get("RequiredResourceAccess.NewValue", ""), mp.get("RequiredResourceAccess.OldValue", "")
            added = [name for pid, name in _M365_PRIV.items() if pid in new and pid not in old]
            if added:
                hits.append(("Privileged API permission added to an application", "high",
                             "added " + ", ".join(added)))
        if op in ("Update company settings", "Update authorization policy"):
            settings = mp.get("ObjectSettings.NewValue", "")
            if re.search(r'"BlockUserConsentForRiskyApps",\s*"Value":\s*"false"', settings, re.I) or \
                    re.search(r"true", mp.get("AllowUserConsentForRiskyApps.NewValue", ""), re.I):
                hits.append(("Protection against consent to risky apps turned off", "high",
                             "users may now consent to applications Microsoft rates risky"))
        if op == "Update user":
            anchor = mp.get("SourceAnchor.NewValue", "").strip('[]" ')
            if anchor:
                hits.append(("ImmutableId set on an account", "high",
                             f"SourceAnchor set to '{anchor}': a federated sign-in can now become this account"))
            for prop, mark in (("StrongAuthenticationMethod", "MethodType"),
                               ("StrongAuthenticationPhoneAppDetail", "DeviceName")):
                n_new = mp.get(f"{prop}.NewValue", "").count(mark)
                n_old = mp.get(f"{prop}.OldValue", "").count(mark)
                if n_new > n_old:
                    hits.append(("MFA method added to an account", "medium",
                                 f"{prop}: {n_old} -> {n_new} method(s)"))
                    break
        if op == "Consent to application" and "risky application" in mp.get("ConsentAction.Reason.NewValue", "").lower():
            hits.append(("Consent to a risky application blocked", "medium",
                         "Microsoft blocked a user's consent to an application it rates risky"))
        n = r.get("n") or {}
        target = raw.get("ObjectId") or raw.get("Target")
        for title, sev, what in hits:
            out.append(_row("m365-persistence", title, sev, [(n.get("ts"), i)], {"user": raw.get("UserId") or n.get("user"), "src_ip": n.get("src_ip")},
                            f"{raw.get('UserId')}: {op} {target or ''} -- {what}".replace("  ", " ")))
    return out


def ad_acl_change(rows, p):
    pairs: dict = {}
    for i, r in enumerate(rows):
        raw = r.get("raw") or {}
        if str(raw.get("EventID")) != "5136" or str(raw.get("AttributeLDAPDisplayName") or "").lower() \
                != "ntsecuritydescriptor":
            continue
        k = raw.get("OpCorrelationID") or f"row{i}"
        pairs.setdefault(k, {})[str(raw.get("OperationType"))] = (i, raw)
    out = []
    for k, ops in pairs.items():
        if "%%14674" not in ops:
            continue
        i, new = ops["%%14674"]
        old = ops.get("%%14675", (None, {}))[1]
        added = set(_ACE.findall(str(new.get("AttributeValue") or ""))) - set(
            _ACE.findall(str(old.get("AttributeValue") or "")))
        if "%%14675" not in ops:                             # nothing to diff against: too noisy to read
            continue
        dn = str(new.get("ObjectDN") or "")
        hits = []
        for ace in added:
            part = ace.split(";")
            if len(part) < 6 or "ID" in part[1]:             # inherited: comes from the parent, not this change
                continue
            kind, rights, who = part[0], part[2], part[5]
            if kind in ("A", "OA") and _CONTROL.search(rights) and not _trustee_is_admin(who):
                hits.append(f"control ({rights}) granted to {who}")
            elif kind == "D" and who in ("WD", "AU") and "LC" in rights:
                hits.append("hidden from everyone (deny list contents)")
        adminsd = "cn=adminsdholder" in dn.lower()
        if not hits and not (adminsd and added):
            continue
        n = rows[i].get("n") or {}
        sev = "high" if adminsd else p["severity"]
        title = ("AdminSDHolder permissions changed" if adminsd else
                 "AD object hidden" if all(h.startswith("hidden") for h in hits) else
                 "AD object permissions granted to an account")
        out.append(_row("ad-acl-change", title, sev, [(n.get("ts"), i)],
                        {"user": new.get("SubjectUserName"), "host": new.get("Computer")},
                        f"{new.get('SubjectUserName')} changed the permissions of {dn}: "
                        + ("; ".join(hits) if hits else "AdminSDHolder is copied onto every admin account")))
    return out


# -- Kerberos (Security 4768 / 4769) -----------------------------------------------------
def _krb_user(v):
    return str(v or "").split("@", 1)[0].strip().lower()


def kerberos_ticket_burst(rows, p):
    """One account asking for service tickets to many DIFFERENT services in a short
    window: Kerberoasting (RC4 tickets) or a sweep of computer accounts (discovery)."""
    groups: dict = {}
    for i, r in enumerate(rows):
        raw = r.get("raw") or {}
        if str(raw.get("EventID")) != "4769" or str(raw.get("Status") or "0x0").lower() not in ("0x0", "0"):
            continue
        svc = str(raw.get("ServiceName") or "").strip()
        t = _t((r.get("n") or {}).get("ts"))
        if not svc or svc.lower().startswith("krbtgt") or t is None:
            continue
        groups.setdefault(_krb_user(raw.get("TargetUserName")), []).append(
            (t, svc.lower(), str(raw.get("TicketEncryptionType") or "").lower(), (r.get("n") or {}).get("ts"), i))
    out = []
    for user, items in groups.items():
        best = _densest(items, p["window_s"], lambda x: x[1], p["services"])
        if not best:
            continue
        svcs = {x[1] for x in best[1]}
        rc4 = sum(1 for x in best[1] if x[2] in ("0x17", "0x18"))
        computers = sum(1 for s_ in svcs if s_.endswith("$"))
        if rc4:
            title, sev = "Possible Kerberoasting (RC4 service tickets)", "high"
        elif computers >= 0.8 * len(svcs):
            title, sev = "Kerberos tickets for many computers", p["severity"]
        else:
            title, sev = "Unusual number of Kerberos service tickets", p["severity"]
        out.append(_row("kerberos-ticket-burst", title, sev, [(x[3], x[4]) for x in best[1]], {"user": user},
                        f"{user} requested tickets for {len(svcs)} different services within "
                        f"{p['window_s'] // 60} min" + (f", {rc4} of them RC4" if rc4 else "")))
    return out


def kerberos_user_enum(rows, p):
    """Pre-authentication for many names that do not exist (4768, 0x6) from one address."""
    groups: dict = {}
    for i, r in enumerate(rows):
        raw = r.get("raw") or {}
        if str(raw.get("EventID")) != "4768" or str(raw.get("Status") or "").lower() != "0x6":
            continue
        t = _t((r.get("n") or {}).get("ts"))
        if t is None:
            continue
        src = str(raw.get("IpAddress") or "").replace("::ffff:", "")
        groups.setdefault(src, []).append((t, _krb_user(raw.get("TargetUserName")), (r.get("n") or {}).get("ts"), i))
    out = []
    for src, items in groups.items():
        best = _densest(items, p["window_s"], lambda x: x[1], p["names"])
        if best:
            out.append(_row("kerberos-user-enum", "Kerberos user enumeration", p["severity"],
                            [(x[2], x[3]) for x in best[1]], {"src_ip": src or None},
                            f"{src or 'one address'} tried {best[0]} account names that do not exist "
                            f"within {p['window_s'] // 60} min"))
    return out


def suspicious_burst(rows, p):
    """Several different low-level Sigma signals on one host within a window."""
    groups: dict = {}
    for i, r in enumerate(rows):
        n = r.get("n") or {}
        if n.get("severity") != "low" or not any(str(d).startswith("sigma:") for d in n.get("detected_by") or []):
            continue
        t = _t(n.get("ts"))
        if t is None:
            continue
        host = str(n.get("host") or "").strip().lower()
        groups.setdefault(host, []).append((t, n.get("rule"), n.get("ts"), i))
    out = []
    for host, items in groups.items():
        best = _densest(items, p["window_s"], lambda x: x[1], p["distinct"])
        if best:
            members = [(x[2], x[3]) for x in best[1]]
            titles = sorted({x[1] for x in best[1]})
            out.append(_row("suspicious-burst", "Burst of suspicious activity", p["severity"], members,
                            {"host": host or None},
                            f"{len(titles)} different suspicious signals within {p['window_s'] // 60} min"
                            + (f" on {host}" if host else "") + ": " + "; ".join(titles[:8])))
    return out


def run(rows, params=None, log=None, about="") -> list:
    """Every behaviour rule over the normalized rows -> detection rows to append."""
    log = log or (lambda m, l="info": None)
    ps = {k: {**v, **((params or {}).get(k) or {})} for k, v in DEFAULTS.items()}
    off = {k for k, v in ((params or {}).items()) if isinstance(v, dict) and v.get("enabled") is False}
    auth = []
    is_auth = bool(_ABOUT_AUTH.search(about))
    for i, r in enumerate(rows):
        a = auth_event(r, is_auth)
        if a:
            auth.append((*a, i))
    # Behind a CDN the address is not the visitor's: the account counts, not the address. (The spray over many
    # addresses reads them as they are: the edges of a CDN are many too.)
    signs = auth
    auth = [(a[0], a[1], None, *a[3:]) if a[2] and server_log.shared_address(a[2]) == "cdn" else a for a in auth]
    flows = list(_flows(rows))
    found, spray_srcs = [], set()
    if "password-spray" not in off:
        try:
            sprays = password_spray(auth, ps["password-spray"])
            found += sprays
            spray_srcs = {f["n"].get("src_ip") for f in sprays}
        except Exception as e:                             # noqa: BLE001
            log(f"behaviour rule password-spray failed: {e}", "warning")
    for name, fn, data in (("brute-force", lambda a, p: brute_force(a, p, spray_srcs), auth),
                           ("distributed-spray", lambda a, p: distributed_spray(a, p, spray_srcs), signs),
                           ("mfa-fatigue", mfa_fatigue, auth), ("port-scan", port_scan, flows),
                           ("host-sweep", host_sweep, flows), ("beaconing", beaconing, flows),
                           ("outbound-flood", outbound_flood, flows),
                           ("inbound-remote-admin", inbound_remote_admin, flows),
                           ("c2-retry", lambda f, p: c2_retry(f, p, {(x["n"].get("src_ip"), x["n"].get("dst_ip"))
                                                                     for x in found if x["raw"]["behaviour"] ==
                                                                     "outbound-flood"}), flows),
                           ("cloud-launch-storm", cloud_launch_storm, rows),
                           ("dns-ptr-sweep", dns_ptr_sweep, rows),
                           ("suspicious-burst", suspicious_burst, rows),
                           ("ad-acl-change", ad_acl_change, rows),
                           ("ad-account-abuse", ad_account_abuse, rows),
                           ("m365-persistence", m365_persistence, rows),
                           ("kerberos-ticket-burst", kerberos_ticket_burst, rows),
                           ("kerberos-user-enum", kerberos_user_enum, rows),
                           ("dns-tunnel", dns_tunnel, rows)):
        if name in off:
            continue
        try:
            got = fn(data, ps[name])
        except Exception as e:                             # noqa: BLE001 -- one rule, never the file
            log(f"behaviour rule {name} failed: {e}", "warning")
            continue
        found += got
    try:
        web = web_behaviour.run(rows, ps, off)
        for f in web:                                      # the server that wrote the lines, where it is one
            hosts = {(rows[i].get("n") or {}).get("host") or "" for i in f["raw"]["example_rows"]}
            if len(hosts) == 1 and "" not in hosts:
                f["n"].setdefault("host", hosts.pop())
        found += web
    except Exception as e:                                 # noqa: BLE001
        log(f"behaviour rules for web logs failed: {e}", "warning")
    log(f"behaviour: {len(auth):,} sign-in row(s), {len(flows):,} connection row(s) checked — "
        f"{len(found)} pattern(s) found" + (": " + "; ".join(f["n"]["rule"] for f in found[:5]) if found else ""),
        "info")
    return found
