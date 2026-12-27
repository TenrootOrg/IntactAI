"""What one web client did over many requests: the checks of behaviour.py for web server, CDN and load
balancer logs. Rust twin: rust/fusion_rs/src/behaviour/web.rs.

Each finding is about one ADDRESS, so an address that many people share (a CDN, a reverse proxy) gives
none: network_audit.web_row puts the forwarded client there where the row has one. Thresholds were
measured on 90,000 requests of one organisation (2026-12-27): scanners asked for 336 to 2,505 host names
an hour, everybody else for 43 at most; the busiest visitors read about 50 objects of one kind.
"""
import re
from collections import Counter, deque
from urllib.parse import unquote

from .network_audit import cdn

DEFAULTS = {
    "web-scan": {"paths": 50, "window_s": 600, "severity": "medium"},
    "web-login-brute-force": {"posts": 20, "window_s": 600, "severity": "medium"},
    "web-host-sweep": {"hosts": 100, "answered": 3, "window_s": 3600, "severity": "medium", "severity_with_answers": "high"},
    "web-attack-kinds": {"kinds": 3, "window_s": 3600, "severity": "medium"},
    "web-login-guessed": {"failures": 10, "window_s": 3600, "severity": "high"},
    "web-bulk-read": {"objects": 200, "window_s": 3600, "severity": "medium"},
    "web-page-walk": {"pages": 20, "window_s": 600, "severity": "medium", "severity_after_guess": "high"},
    "web-changes-after": {"writes": 5, "severity": "high", "severity_after_scan": "medium"},
    "web-blind-write": {"refused": 20, "severity": "medium"},
    "web-file-taken": {"severity": "medium"},
}

_LOGIN_PATH = re.compile(r"(log[_-]?in|log[_-]?on|sign[_-]?in|wp-login\.php|xmlrpc\.php|/auth\b|/session|"
                         r"/token\b|j_security_check|owa/auth|/api/v\d+/login|/user/login|/account/login)", re.I)
_ID = r"(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,})"
_PATH_ID = re.compile(rf"(?<=/){_ID}(?=/|$)", re.I)
_QUERY_ID = re.compile(rf"[?&]([\w.-]*id)=({_ID})(?=&|$)", re.I)
_PAGE = re.compile(r"[?&](offset|page|skip|start|cursor|after|start_?index|page_?(?:no|num|number|index))=([^&]+)", re.I)
_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|webm)$", re.I)
_ROBOT = re.compile(r"bot\b|crawl|spider|slurp|uptime|pingdom|statuscake|site24x7|monitor|health", re.I)
_SETTINGS = re.compile(r"/(?:admin\w*|settings?|config\w*|preferences|manage\w*|setup|system|users?|roles?|permissions?)(?:/|$)", re.I)
# What each page of a web site sends by itself: no change that a person made.
_CHATTER = re.compile(r"/cdn-cgi/|/(?:rum|collect|analytics|beacon|telemetry|metrics|events?|logs?|track\w*|logout|heartbeat|ping)(?:/|$)", re.I)
_FILE = re.compile(r"/[^/]*(?:import|export|backup|dump)[^/]*/.*\.(?:csv|sql|bak|zip|xlsx|gz|7z|tar|rar)$|/[^/]*(?:export|backup|dump)[^/]*\.(?:csv|sql|bak|zip|xlsx|gz|7z|tar|rar)$"
                   r"|/[^/]*\bdebug\b", re.I)
# Columns of a forward proxy or web gateway: its users ask for the hosts of everybody.
_GATEWAY = {"urlcategory", "urlclass", "urlsupercategory", "curi", "hierarchy", "umbrellaaction", "ccl"}
# What a payload in the address is an attempt at. One kind is one broken link or one curious person.
_PAYLOADS = [(k, re.compile(p)) for k, p in (
    ("SQL injection", r"union\s+(?:all\s+)?select|information_schema|\bor\s+1\s*=\s*1|\bsleep\(\d|waitfor\s+delay|'\s*or\s*'"),
    ("cross-site scripting", r"<script|javascript:|onerror\s*=|<svg|<img\s"),
    ("path traversal", r"\.\./\.\./|/etc/passwd|win\.ini"),
    ("lookup injection", r"\$\{(?:jndi|lower|upper|env|::-)"),
    ("command injection", r"/bin/(?:ba)?sh|[;|]\s*(?:id|cat|wget|curl|uname|whoami)\b|\$\((?:id|cat|curl|wget|whoami)\b|cmd\.exe|powershell"),
    ("code injection", r"\{\{\d+\*\d+\}\}|freemarker|<\?php|php://(?:input|filter)|allow_url_include"),
    ("secret files", r"/\.(?:env|git|svn|aws|ssh)\b"))]


def _norm(k):
    return re.sub(r"[\W_]", "", str(k)).lower()


class Visit:
    """One request. `page` is host and path, `path` the path alone, `query` with its question mark."""
    __slots__ = ("t", "src", "page", "path", "query", "site", "method", "status", "ts", "row", "weight", "raw")

    def __init__(self, t, i, r):
        n, raw = r["n"], r.get("raw") or {}
        self.t, self.row, self.raw, self.src, self.ts = t, i, raw, n["src_ip"], n.get("ts")
        self.page, _, q = str(n["url"]).partition("?")
        q = q or next((str(raw[k]) for k in ("cs-uri-query", "clientRequestQuery", "query_string", "url.query") if raw.get(k)), "")
        self.query = "?" + q.lstrip("?") if q else ""
        rest = self.page.split("://", 1)[-1]
        host, slash, path = rest.partition("/")
        self.path = slash + path or "/"
        self.site = host.split(":")[0].lower() or str(n.get("domain") or "").lower()
        self.method, self.status = str(n.get("http_method") or "").upper(), str(n["http_status"])
        v = str(raw.get("sampleInterval") or 1)            # Cloudflare's analytics keep one of so many requests
        self.weight = max(1, int(v)) if v.isdigit() and v.isascii() and len(v) < 7 else 1

    @property
    def ok(self):
        return self.status.startswith("2")

    @property
    def sign_in(self):
        return self.method == "POST" and "/admin/realms/" not in self.path and bool(_LOGIN_PATH.search(self.page))

    @property
    def write(self):
        return self.method in ("POST", "PUT", "PATCH", "DELETE") and not self.sign_in and not _CHATTER.search(self.path)

    @property
    def shape(self):
        return _PATH_ID.sub("#", self.path)


def _agents(vs):
    return {str(v) for x in vs for k, v in x.raw.items() if v and _norm(k).endswith(("useragent", "useragentoriginal"))}


def _least(need, vs):
    """The count that is enough in a sampled log: one row of ten kept, so about a tenth is left."""
    return max(10, need // min(v.weight for v in vs)) if need > 10 else need


def run(rows, ps, off) -> list:
    """Every check of this file -> detection rows."""
    from .behaviour import _densest, _public, _row, _t, _windows
    by_src: dict = {}
    for i, r in enumerate(rows):
        n = r.get("n") or {}
        if n.get("src_ip") and n.get("url") and n.get("http_status"):
            t = _t(n.get("ts"))
            if t is not None:
                by_src.setdefault(n["src_ip"], []).append(Visit(t, i, r))
    out = []

    def add(rule, title, sev, vs, extra, text):
        out.append(_row(rule, title, sev, [(v.ts, v.row) for v in vs], extra, text))

    def densest(vs, p, key, need):
        return _densest([(v.t, v) for v in vs], p["window_s"], lambda x: key(x[1]), need)

    for src, vs in by_src.items():
        vs.sort(key=lambda v: v.t)
        robot = shared = None                              # read from the agents, and only when a count was reached

        def lone():
            """Is the address one client? A private address with many browsers is a reverse proxy."""
            nonlocal shared
            if shared is None:
                shared = False if any(v.raw.get(k) for v in vs[:1] for k in ("rayName", "RayID")) else \
                    cdn(src) or not _public(src) and len(_agents(vs)) > 10
            return not shared

        def outsider():
            """From outside, and no search engine or monitor by its own words (it may lie: lower, never quiet)"""
            nonlocal robot
            if robot is None:
                robot = any(_ROBOT.search(a) for a in _agents(vs[:1]))
            return _public(src) and not robot

        after = {}                                         # what the address did -> since when

        def on(name):
            return None if name in off else ps[name]

        # Many different paths that do not exist: a scanner walking a word list, not a visitor. (The same path on
        # many hosts is the sweep below.)
        p, bad = on("web-scan"), [v for v in vs if v.status.startswith("4")]
        if p and len(bad) >= 10:
            best = densest(bad, p, lambda v: v.path, _least(p["paths"], bad))
            if best and lone():
                win = [x[1] for x in best[1]]
                after["scan"] = win[0].t
                add("web-scan", "Web scanning", p["severity"], win, {"src_ip": src}, f"{src} asked for {best[0]} different paths that returned 4xx")

        p = on("web-login-brute-force")
        logins = [v for v in vs if v.sign_in]
        if p and logins:
            for w in _windows([(v.t, v) for v in logins], p["window_s"]):
                win = [x[1] for x in w]
                posts = sum(v.weight for v in win)
                if posts >= p["posts"] and lone():
                    paths = sorted({v.page for v in win})
                    add("web-login-brute-force", "Web login brute force", p["severity"], win, {"src_ip": src, "url": paths[0]},
                        f"{src} posted {posts} times to {', '.join(paths[:3])}")

        # One address asks for the names of a list. (Not in the log of a gateway: its users ask for all hosts.)
        p = on("web-host-sweep")
        named = [v for v in vs if v.site] if p and _public(src) else []
        best = densest(named, p, lambda v: v.site, _least(p["hosts"], named)) if named else None
        if best and lone() and not _GATEWAY & set(map(_norm, best[1][0][1].raw)):
            win = [x[1] for x in best[1]]
            ok = sorted({v.site for v in win if v.ok})
            after["sweep"] = win[0].t
            add("web-host-sweep", "One address asked for many host names", p["severity_with_answers" if len(ok) >= p["answered"] and outsider() else "severity"],
                win, {"src_ip": src}, f"{src} asked for {best[0]:,} different host names within {p['window_s'] // 60} min, {len(ok):,} of them answered"
                + (": " + ", ".join(ok[:5]) if ok else ""))

        # A test of the site with a tool. A refused attempt alone is context (sigma_eval.lowered).
        p = on("web-attack-kinds")
        tried = []
        for v in vs if p else ():
            url = (v.path + v.query).replace("+", " ")
            url = (unquote(url) if "%" in url else url).lower()
            tried += [(v.t, v, k) for k, rx in _PAYLOADS if rx.search(url)]
        best = _densest(tried, p["window_s"], lambda x: x[2], p["kinds"]) if tried else None
        if best and lone():
            win = list({x[1].row: x[1] for x in best[1]}.values())       # a request with two kinds is one request
            after["scan"] = min(after.get("scan", win[0].t), win[0].t)
            add("web-attack-kinds", "One address tried several kinds of web attack", p["severity"], win, {"src_ip": src},
                f"{src} tried {', '.join(sorted({x[2] for x in best[1]}))} in {len(win):,} requests within {p['window_s'] // 60} min, "
                f"{sum(v.status[:1] in ('2', '5') for v in win):,} answered")

        # Many refused sign-ins on one path, then one that worked. An identity server often logs the failures
        # alone. An office behind one address has a few errors among many successes: so the failures must
        # also be more than the successes before.
        p = on("web-login-guessed")
        groups: dict = {}
        for v in logins if p else ():
            groups.setdefault(v.page, []).append(v)
        for page, l in groups.items():
            fails, oks = deque(), deque()
            for v in l:
                for q in (fails, oks):
                    while q and v.t - q[0].t > p["window_s"]:
                        q.popleft()
                if v.status in ("401", "403") or v.status == "400" and "/token" in page.lower():
                    fails.append(v)
                elif v.ok or v.status in ("302", "303"):
                    n = sum(x.weight for x in fails)
                    if n >= p["failures"] and n > sum(x.weight for x in oks) and lone():
                        after["guess"] = min(after.get("guess", v.t), v.t)
                        add("web-login-guessed", "Password guessing that worked", p["severity"], [*fails, v], {"src_ip": src, "url": page, "domain": v.site},
                            f"{src} was refused {n:,} times at {page} within {p['window_s'] // 60} min, then signed in at {v.ts}")
                        break
                    oks.append(v)

        # -- what the address read and changed
        p = on("web-bulk-read")
        kinds: dict = {}
        for v in vs if p else ():
            if v.ok and v.method in ("GET", "") and not _STATIC.search(v.path):
                kind, m = v.shape, _QUERY_ID.search(v.query)
                if m:
                    kinds.setdefault((v.site, f"{kind}?{m.group(1)}=#"), []).append((v.t, v, f"{v.path}?{m.group(2)}"))
                elif kind != v.path:
                    kinds.setdefault((v.site, kind), []).append((v.t, v, v.path))
        _reads(add, kinds, p, "objects", src, lone, "web-bulk-read", "One client read many objects of one kind", "different objects of",
               lambda: p["severity"] if outsider() else "low", _densest)

        p = on("web-page-walk")
        kinds = {}
        for v in vs if p else ():
            m = _PAGE.search(v.query) if v.ok and v.method in ("GET", "") else None
            if m:
                kinds.setdefault((v.site, f"{v.shape}?{m.group(1)}="), []).append((v.t, v, m.group(2)))
        kinds = {k: l for k, l in kinds.items() if _rising(l)}
        _reads(add, kinds, p, "pages", src, lone, "web-page-walk", "One client copied a list page by page", "pages of",
               lambda: p["severity_after_guess"] if "guess" in after else p["severity"] if outsider() else "low", _densest)

        p = on("web-changes-after")
        if p and after:
            since = min(after.values())
            win = [v for v in vs if v.t >= since and v.ok and v.write]
            if len(win) >= (1 if "guess" in after else p["writes"]) and lone():
                top = Counter(f"{v.method} {v.site}{v.shape}" for v in win)
                why = "guessing a password" if "guess" in after else "a sweep over host names" if "sweep" in after else "a scan"
                add("web-changes-after", "Changes by an address that attacked the web site", p["severity_after_scan" if set(after) == {"scan"} else "severity"], win, {"src_ip": src},
                    f"{src} made {len(win):,} changes that were accepted after {why}: {len({v.page for v in win}):,} paths on {len({v.site for v in win}):,} host(s): "
                    + ", ".join(f"{k} ({c:,})" for k, c in sorted(top.items(), key=lambda x: (-x[1], x[0]))[:8]))

        # A change of a setting that nobody signed in for. (The log may start in the middle of a session: context alone.)
        p = on("web-blind-write")
        tries = [v for v in vs if v.write and _SETTINGS.search(v.path)] if p else []
        done = [v for v in tries if v.ok]
        first = next((v.t for v in logins if v.ok or v.status in ("302", "303")), None)
        if done and (first is None or done[0].t < first) and lone():
            refused = sum(v.weight for v in tries if v.status.startswith("4") and v.t <= done[-1].t)
            add("web-blind-write", "Setting changed by an address with no sign-in", p["severity"] if refused >= p["refused"] else "low", done, {"src_ip": src, "url": done[0].page},
                f"{src} made {len(done):,} accepted change(s) on settings or administration paths and the log shows no sign-in before; {refused:,} were refused: "
                + ", ".join(sorted({v.site + v.shape for v in done})[:5]))

        p = on("web-file-taken")
        files = [v for v in vs if v.ok and v.method in ("GET", "") and _FILE.search(v.path) and not _STATIC.search(v.path)] if p else []
        if files and lone():
            add("web-file-taken", "Export, backup or debug page read", p["severity"] if after else "low", files, {"src_ip": src, "url": files[0].page},
                f"{src} read {len({v.page for v in files}):,} export, backup or debug address(es)" + (", and it attacked the web site too" if after else "") + ": "
                + ", ".join(sorted({v.page for v in files})[:5]))
    return out


def _rising(l) -> bool:
    """Do the values go up, as they do for a program that reads the next page? A cursor is no number."""
    nums = [int(x[2]) for x in l if x[2].isdigit() and x[2].isascii() and len(x[2]) < 16]
    if len(nums) < len(l) / 2 or len(nums) < 2:
        return True
    return sum(b > a for a, b in zip(nums, nums[1:])) >= 0.6 * (len(nums) - 1)


def _reads(add, kinds, p, need, src, lone, rule, title, what, sev, densest):
    """One finding for each host, with the kinds of object that one client read in bulk"""
    found: dict = {}
    for (site, kind), l in kinds.items():
        best = densest(l, p["window_s"], lambda x: x[2], _least(p[need], [x[1] for x in l]))
        if best and lone():
            found.setdefault(site, []).append((best[0], kind, best[1]))
    for site, l in found.items():
        l.sort(key=lambda x: (-x[0], x[1]))
        add(rule, title, sev(), [x[1] for x in l[0][2]], {"src_ip": src, "domain": site, "url": site + l[0][1]},
            f"{src} read within {p['window_s'] // 60} min from {site or 'this server'}: " + ", ".join(f"{n:,} {what} {k}" for n, k, _ in l[:5]))
