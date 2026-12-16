"""Fusion weighting: what a detection is WORTH, decided by a rules catalogue.

WHY THIS EXISTS. 2026-10-07, a real two-server admin case: 133 of 148 findings
were HIGH -- WinRAR installers as "renamed binaries", a security agent's own
updater as a "suspicious service" 45 times, every website the admins visited as
"shared C2" -- and the report built an "active compromise since 2022" on them.
Each fix was a hand-written exception in a different file. Patterns like these
keep turning up, so the decisions live in one catalogue instead:

    config/fusion_weighting.yaml          shipped with the release, re-read per fuse
    <data>/fusion_weighting.local.yaml    this box's own rules and switches (optional,
                                          survives upgrades; checked FIRST)

Two kinds of rule:

  entity_rules   applied to every mapped entity as the graph is assembled. `when`
                 matches artifact (glob), entity type, flags, words in an attribute,
                 an attribute regex, a path regex (norm_path) and/or a named
                 CHECK; `then` sets a severity or an anomaly score and adds/removes
                 flags. First match wins.
  pattern_rules  graph-level patterns over findings (e.g. recurring maintenance):
                 a function registered with @pattern(name), its thresholds in YAML.

Every change is stamped on the item (attrs["weighting"]: rule, from, to, reason),
so the UI and the report can say WHY something weighs what it does.

Safety, built in: a rule never lowers a CRITICAL unless it says
`allow_lower_critical: true`; a broken rule is skipped and reported, never the
fuse; a catalogue that cannot be read leaves everything as mapped and says so.
Each rule carries `examples:`; tests/test_fusion_weighting_catalogue.py runs
every one, so a new rule needs no new test file.
"""
from __future__ import annotations

import fnmatch
import functools
import hashlib
import ipaddress
import os
import re
import threading

from . import severity as sev

CATALOGUE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                         "config", "fusion_weighting.yaml")
LOCAL_NAMES = ("/app/data/fusion_weighting.local.yaml",)

_LOCK = threading.Lock()
_CACHE: dict = {"key": None, "rules": None, "error": None}
_PATTERNS: dict = {}


# ---------------------------------------------------------------- named checks
# The vocabulary `when: {check: ...}` can use. Each takes the entity's attribute
# VALUES named in the rule's `args` and answers True/False. Add one here when a
# pattern needs logic a word list or a regex cannot express.

def _stem(v) -> str:
    v = str(v or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    v = v.rsplit(".", 1)[0] if "." in v else v
    return "".join(c for c in v if c.isalnum())


def same_program(name, original) -> bool:
    """The on-disk name is the ORIGINAL name plus a version / installer / copy
    suffix (winrar-x64-611.exe <- WinRAR.exe). A masquerade renames to a different
    name; an original shorter than 4 characters (cmd, sc) never qualifies."""
    n, o = _stem(name), _stem(original)
    return len(o) >= 4 and n != o and n.startswith(o)


_INSTALLER_NAME = re.compile(r"setup|install|\d{3,}|\d+\.\d+", re.I)


def installer_of_same_program(name, original) -> bool:
    """A downloaded INSTALLER of the program: its own name plus a version number
    (3+ digits or dotted) or a setup/install word -- winrar-x64-611.exe,
    putty-64bit-0.81-installer.msi <- the program's original name. Narrower than
    same_program on purpose: procdump64.exe <- procdump is the same program but
    the tool itself, and dual-use tools stay as the detection rated them."""
    return same_program(name, original) and bool(_INSTALLER_NAME.search(_stem_raw(name)))


def _stem_raw(v) -> str:
    v = str(v or "").replace("\\", "/").rsplit("/", 1)[-1]
    return v.rsplit(".", 1)[0] if "." in v else v


def local_ip(value) -> bool:
    """A private, link-local, loopback or reserved address -- the local network."""
    try:
        ip = ipaddress.ip_address(str(value or "").split(":")[0])
    except ValueError:
        return False
    return ip.is_private or ip.is_link_local or ip.is_loopback or ip.is_reserved


_VOWELS = set("aeiou")


def random_label(domain) -> bool:
    """The registrable label reads like a generated string (lzqmjakbblmvy): long
    and nearly vowel-free. ponytail: vowel ratio, not a DGA model."""
    parts = [p for p in str(domain or "").lower().split(".") if p]
    label = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
    letters = [c for c in label if c.isalpha()]
    return len(letters) >= 8 and sum(c in _VOWELS for c in letters) / len(letters) < 0.25


# Registry path parts too common to name a product.
_GENERIC_KEY_PARTS = frozenset((
    "hklm", "hkcu", "hku", "hkcr", "registry", "machine", "user", "software", "wow6432node",
    "policies", "microsoft", "windows", "windows nt", "currentversion", "system",
    "currentcontrolset", "controlset001", "controlset002", "services", "parameters",
    "features", "classes", "settings", "config"))


# Where installed programs live: only an administrator can write here. A folder named
# after a product ANYWHERE (C:\\Users\\Public\\Windows Defender\\x.exe) proved nothing.
_INSTALL_ROOT = re.compile(r"^c:\\(?:program files(?: \(x86\))?|programdata\\microsoft)\\([^\\]+)\\")


def writes_own_settings(proc, details) -> bool:
    """The process changing a settings key runs from the install folder of the product
    that key belongs to: C:\\Program Files\\<Product>\\x.exe writing ...\\<Product>\\...
    -- a program updating or protecting itself. A clean Nextron domain controller and
    APT29's boxes carried "Defender functionalities disabled" findings that were
    Defender's own service writing its own key. A shell, reg.exe or PowerShell run from
    System32 never matches, so tampering by anything else keeps its severity."""
    m = re.search(r"(?:RegKey|TgtObj|TargetObject)\s*:\s*([^¦]+)", str(details or ""), re.I)
    root = _INSTALL_ROOT.match(norm_path(proc))
    if not m or not root:
        return False
    product = root.group(1).strip()
    parts = {p.strip().lower() for p in m.group(1).split("\\") if p.strip()}
    return len(product) >= 4 and product not in _GENERIC_KEY_PARTS and product in parts


_PATH_PREFIX = re.compile(r"^(?:\\\\\?\\|\\\?\?\\)|^\\device\\harddiskvolume\d+(?=\\)")
_PATH_VARS = (("%systemroot%", "c:\\windows"), ("%windir%", "c:\\windows"),
              ("\\systemroot\\", "c:\\windows\\"), ("%programfiles%", "c:\\program files"),
              ("%programdata%", "c:\\programdata"))


def norm_path(v) -> str:
    """A Windows path in one comparable form: lower case, no quotes, no \\\\?\\ or \\??\\
    prefix, \\Device\\HarddiskVolumeN\\ and %SystemRoot% spelled as C:\\... The same
    program reaches us in all of these forms (handles, services, kernel paths); a rule
    that read only C:\\ let the other spellings keep a severity the plain one lost.
    ponytail: the volume is assumed to be C:, which is where Windows itself lives."""
    v = str(v or "").strip().strip('"').lower()
    v = _PATH_PREFIX.sub(lambda m: "c:" if m.group(0).startswith("\\device") else "", v)
    for var, real in _PATH_VARS:
        if v.startswith(var):
            v = real + v[len(var):]
    return v


# The last alternative: a short hex suffix after _ or - (msagent_f8, postex_ab,
# status_4f) is a C2 framework's default per-run part too; it read as a fixed name.
# (?<![0-9a-f]): a hex run is tried from its start only -- where its start failed, no later
# position of it can match -- each try read the run to its end (32 KB: 9 s, round 11).
_VARIABLE_PART = re.compile(r"\d{2,}|(?<![0-9a-f])(?=[0-9a-f]*\d)[0-9a-f]{4,}|[_-][0-9a-f]{2,}$", re.I)


def fixed_pipe_name(pipe) -> bool:
    """The pipe name has no variable part (no run of 2+ digits, no hex run of 4+ with a
    digit, no short hex suffix). Windows' own pipes are fixed words (SearchTextHarvester);
    a C2 framework's post-exploitation pipes carry a per-run suffix (postex_1a2b,
    msagent_f8, MSSE-1234-server), and one of those in an OS program is an injected
    beacon, not the program's own pipe."""
    name = str(pipe or "").rsplit("\\", 1)[-1]
    return bool(name) and not _VARIABLE_PART.search(name)


def no_content(details) -> bool:
    """Every "Key: value" the detection carries is empty or n/a -- it fired on an event
    that recorded nothing (WMI Persistence with nine n/a fields)."""
    vals = [p.split(":", 1)[1].strip().lower() for p in str(details or "").split("¦") if ":" in p]
    return bool(vals) and all(v in ("", "n/a", "-", "none", "null") for v in vals)


# The collection agent's own install folder: only an administrator writes there.
_AGENT_HOME = r"^c:\\program files(?: \(x86\))?\\velociraptor\\"
_AGENT_BIN = re.compile(_AGENT_HOME + r"velociraptor[^\\]*\.exe$")
_AGENT_TOOL = re.compile(_AGENT_HOME + r"tools\\[^\\]+$")


def collection_provenance(parent) -> bool:
    """The row's PARENT image -- the one the source logged in its own column (the
    mapper's ev_parent) -- is the installed collection agent or a tool in its tools
    folder. 2026-12-15 reviews: an unused "Program Files\\Velociraptor\\Tools\\"
    argument, a parent named velociraptor.exe in C:\\Users\\Public, and a
    "¦ ParentProc: ...Velociraptor.exe" written into a command line (the display
    Details is unescaped) were all lowered as "our own collection". No logged parent,
    no provenance."""
    p = norm_path(parent)
    return bool(_AGENT_BIN.match(p) or _AGENT_TOOL.match(p))


# What the "Suspicious Service Path" rule fires on besides a spelling: a shell, script host
# or LOLBin named in the path, or 50+ base64-like characters (its own selection list).
_SVC_STRONG = re.compile(r"powershell|cmd\.exe|csc\.exe|mshta\.exe|regsvr32\.exe|rundll32\.exe|wscript\.exe"
                         r"|cscript\.exe|msiexec\.exe|certutil\.exe|bitsadmin\.exe|[a-z0-9/+=]{50}", re.I)
# Folders only an administrator can write: the driver store, System32\drivers, Program
# Files, the Default profile. ASCII names only (no look-alike letters, no "..").
_ADMIN_DIR = re.compile(r"(?a)c:\\(?:windows\\system32\\(?:driverstore\\filerepository|drivers)"
                        r"|program files(?: \(x86\))?|users\\default)(?:\\[a-z0-9_ (){}-]+(?:\.[a-z0-9_ (){}-]+)*)+\\?")
_TOKEN = re.compile(r'"([^"]*)"|(\S+)')


def service_path_admin_only(details, truncated=None) -> bool:
    """A 7045 row ("Svc: <name> ¦ Path: <ImagePath>") whose program -- quoted, or one
    unbroken token -- is an .exe in an administrator-only folder, every other token a
    switch or a path in such a folder, and nothing the rule flags for itself. The rule
    fires on "%SystemRoot%" and "appdata" anywhere; the driver store spelled that way, or
    Program Files given the Default profile, has nothing a user can plant. A second "¦"
    (one written into a service name) reads as another field: never matched; nor is a
    path cut for display (an argument past the cut is unread)."""
    if truncated:
        return False
    parts = str(details or "").split("¦")
    if len(parts) != 2 or not parts[0].strip().lower().startswith("svc:") \
            or not parts[1].strip().lower().startswith("path:"):
        return False
    image = parts[1].strip()[5:].strip()
    if not image or _SVC_STRONG.search(image):
        return False
    toks = [q or b for q, b in _TOKEN.findall(image)]

    def admin(t):
        return bool(_ADMIN_DIR.fullmatch(norm_path(t)))
    return (admin(toks[0]) and norm_path(toks[0]).endswith(".exe")
            and all(re.fullmatch(r"(?a)[-/][a-z0-9_]+", t, re.I) or admin(t) for t in toks[1:]))


# PowerShell's own Copy-Item -ToSession helpers, each logged as a script block that only
# DEFINES the function. "function PSSetFileMetadata {...}" anywhere in a timestomp script, or
# "; whoami" after the definition, lowered it (2026-12-16 review round 5).
_PS_HELPER = re.compile(r"(?i)function\s+(?:pstargetsupportsalternatestreams|pssetfilemetadata|psgetfilemetadata"
                        r"|pscopyfiletoremotesession|pscopytosessionhelper|pscopyfromsessionhelper)\s*\{")
# What a brace count cannot read the way PowerShell does: comments, here-strings,
# sub-expressions and ${} names, look-alike quotes.
_PS_OPAQUE = re.compile(r"#|@[\"']|\$[({]|[\u2018-\u201f]")
_PS_SQ = re.compile(r"'(?:[^']|'')*'")
_PS_DQ = re.compile(r"\"(?:[^\"`]|`.)*\"", re.S)


def _blank_ps_strings(s: str) -> str:
    """Each PowerShell string literal of `s` as '' -- the same as re.sub of
    '(?:[^']|'')*'|"(?:[^"`]|`.)*" (round 11), in linear time: that regex read from every
    `"` of a `"`"`"... run to its end (32 KB: seconds). A quote kind whose literal fails once
    never matches later (its read is deterministic, and every later quote of that kind is
    inside it), so it is not tried again."""
    out, pos, dead = [], 0, ""
    while True:
        at = [i for i in (-1 if q in dead else s.find(q, pos) for q in "'\"") if i >= 0]
        if not at:
            break
        i = min(at)
        m = (_PS_SQ if s[i] == "'" else _PS_DQ).match(s, i)
        if m is None:
            dead += s[i]
            out.append(s[pos:i + 1])
            pos = i + 1
        else:
            out.append(s[pos:i] + "''")
            pos = m.end()
    return "".join(out) + s[pos:]


def powershell_helper_definition(details, truncated=None) -> bool:
    """Details is one "ScriptBlock:" field holding ONE helper definition and nothing else: it
    starts with the definition and its first "{" closes at the very end, counted with strings
    left out. Text the count cannot read the way PowerShell does is never the helper."""
    if truncated:
        return False
    k, _, sb = str(details or "").partition(":")
    sb = sb.strip()
    m = _PS_HELPER.match(sb)
    if k.strip().lower() != "scriptblock" or "¦" in sb or not m \
            or _PS_OPAQUE.search(sb) or _UNREADABLE.search(sb) or _OFFENSIVE.search(sb):
        return False
    body, depth = _blank_ps_strings(sb[m.end() - 1:]), 0
    for i, ch in enumerate(body):
        depth += (ch == "{") - (ch == "}")
        if depth == 0:
            return i == len(body) - 1
    return False


CHECKS = {"same_program": same_program, "installer_of_same_program": installer_of_same_program,
          "local_ip": local_ip, "random_label": random_label,
          "writes_own_settings": writes_own_settings, "no_content": no_content,
          "fixed_pipe_name": fixed_pipe_name, "collection_provenance": collection_provenance,
          "service_path_admin_only": service_path_admin_only,
          "powershell_helper_definition": powershell_helper_definition}


def pattern(name):
    """Register a graph-level pattern function `fn(g, params) -> int` (rows changed)."""
    def deco(fn):
        _PATTERNS[name] = fn
        return fn
    return deco


# ------------------------------------------------------------------- catalogue

def _load_yaml(path):
    import yaml
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load(paths=None) -> dict:
    """The merged catalogue: {"entity_rules": [...], "pattern_rules": [...],
    "error": str|None}. Local rules come first; `disable: [ids]` in the local
    file switches shipped rules off. Cached until a file changes."""
    paths = list(paths) if paths else [p for p in LOCAL_NAMES if os.path.exists(p)] + [CATALOGUE]
    key = tuple((p, os.path.getmtime(p) if os.path.exists(p) else None) for p in paths)
    with _LOCK:
        if _CACHE["key"] == key:
            return _CACHE["rules"]
        out = {"entity_rules": [], "pattern_rules": [], "phases": {}, "error": None}
        disabled: set = set()
        for p in paths:
            try:
                doc = _load_yaml(p)
            except Exception as e:                    # noqa: BLE001 -- never the fuse
                out["error"] = f"{os.path.basename(p)}: {type(e).__name__}: {e}"[:300]
                continue
            disabled |= set(doc.get("disable") or [])
            out["entity_rules"] += [r for r in doc.get("entity_rules") or [] if isinstance(r, dict)]
            out["pattern_rules"] += [r for r in doc.get("pattern_rules") or [] if isinstance(r, dict)]
            ph = doc.get("phases") or {}
            if not isinstance(ph, dict):             # `phases: time` -- say so, never fail a fuse
                out["error"] = f"{os.path.basename(p)}: phases must be a mapping"
                ph = {}
            for k, v in ph.items():                   # local first, so it wins
                out["phases"].setdefault(k, v)
        for k in ("entity_rules", "pattern_rules"):
            out[k] = [r for r in out[k] if r.get("id") not in disabled and r.get("enabled", True)]
        _CACHE.update(key=key, rules=out)
        return out


# ---------------------------------------------------------------- entity rules

def _artifact_of(e) -> str:
    a = (e.attrs or {}).get("artifact")
    if a:
        return str(a)
    for ev in e.evidence or []:
        return str(ev.locator or "").split("/row=")[0]
    return ""


def _words(v):
    return [str(w).lower() for w in (v if isinstance(v, list) else [v])]


@functools.lru_cache(maxsize=256)
def _glob(pattern: str):
    return re.compile(fnmatch.translate(pattern.lower()))


# What a folded Hayabusa episode's exemplar row says (mappers/agentic.py). The
# catalogue used to judge an episode by that ONE row: a browser helper launch at
# 03:15 and a real getsystem pipe at 03:45 under the same rule were one episode,
# the helper's row was the exemplar, and the getsystem went low with it.
# The account is one of them: a row run by another account than the example's took the
# example's account when judged (2026-12-16 overnight review).
_ROW_ATTRS = frozenset(("details", "ev_proc", "ev_cmdline", "ev_parent", "ev_user"))


def _reads_row(w: dict) -> bool:
    used = (set(w.get("attr_words") or {}) | set(w.get("attr_regex") or {})
            | set(w.get("path_regex") or {}) | set(w.get("args") or [])
            | ({"ev_cmdline"} if _COMMAND_KEYS & set(w) else set()))
    return bool(used & _ROW_ATTRS)


_COMMAND_KEYS = frozenset(("command_lacks", "command_shows", "command_is", "command_sha256"))


_NO_VALUE = ("", "null", "-", "n/a", "none")


def _cut_by_delimiter(attrs) -> bool:
    """The command may end where the attacker's text says (mappers.details.cut_by_delimiter;
    the "¦ ParentProc:" trap of night review 2). The mapper reads that on the whole Details
    when it cuts Details for display (cmd_cut); a cut Details without that verdict proves
    nothing -- padding past the cut hid the injected field (2026-12-16 review round 4)."""
    from .mappers import details as DET
    if attrs.get("cmd_cut") is not None:
        return bool(attrs["cmd_cut"])
    return bool(attrs.get("truncated")) or DET.cut_by_delimiter(attrs.get("details"))


def _ambiguous_fields(attrs) -> bool:
    from .mappers import details as DET
    if attrs.get("cmd_cut") is not None:
        return bool(attrs["cmd_cut"])
    return DET.cut_by_delimiter(attrs.get("details"))


def own_text(attrs) -> tuple:
    """(the command the row itself recorded, whether that text is whole). Its command
    line (the mappers keep it uncut), a PowerShell history line, else what a PowerShell
    event logged (script block, pipeline payload/data, the host application in its
    context) read from Details -- NOT whole when the mapper cut the line or Details for
    display, or the script block is one part of several (attrs["truncated"]). ('', True)
    when it recorded none. A parent's command is not the row's."""
    from .mappers import details as DET
    whole = not attrs.get("truncated")
    if str(attrs.get("ev_cmdline") or "").strip().lower() not in _NO_VALUE:
        return str(attrs["ev_cmdline"]), not _cut_by_delimiter(attrs)
    if str(attrs.get("command") or "").strip().lower() not in _NO_VALUE:
        return str(attrs["command"]), whole
    pd = DET.parse_details(str(attrs.get("details") or ""))
    if str(pd.get("cmdline") or "").strip().lower() not in _NO_VALUE:
        return str(pd["cmdline"]), whole and not DET.cut_by_delimiter(attrs.get("details"))
    # a script that held " ¦ " ends where its text says, as a command does (round 11)
    return " ".join(str(pd[k]) for k in ("scriptblock", "payload", "data", "contextinfo")
                    if str(pd.get(k) or "").strip().lower() not in _NO_VALUE), whole and not _cut_by_delimiter(attrs)


def own_command(attrs) -> str:
    return own_text(attrs)[0]


# Text a "lacks" test cannot read back: cmd's %v:~n,m% / !v:~n,m! substrings, any cmd
# variable expanded (%a%%b%, !v!) or a `call` re-parsing a line, char codes, -join/-bxor
# assembly. A command showing any of these never proves an absence: `set a=c&set b=l&
# call wevtutil %a%%b% Security` "cleared nothing" (2026-12-15 night review 2).
_UNREADABLE = re.compile(r"[%!][^%!\s]*:~|%[a-z_]\w*%|![a-z_]\w*!|(?:^|[&|(])\s*call\s"
                         r"|\[char\]\s*\d|\[char\[\]\]|-join\b|-bxor\b", re.I)
# Another offensive technique in view: a rule's name being absent from such a command
# lowers nothing (2026-12-15 night review 2: token-privilege code beside
# Invoke-ReflectivePEInjection -PEBytes went "no Mimikatz command", one step down).
# Hands-on activity chained after the benign text counts too: recon, a download cradle,
# text run as code, an encoded command (2026-12-16 review round 5: "; whoami /all" or
# "& powershell -enc ..." appended to the benign example still lowered).
_OFFENSIVE = re.compile(r"reflectivepe|reflective\w*(?:loader|inject)|pebytes|shellcode|virtualalloc"
                        r"|writeprocessmemory|createremotethread|ntcreatethreadex|queueuserapc"
                        r"|minidumpwritedump|frombase64string|invoke-tokenmanipulation"
                        r"|impersonateloggedonuser|duplicatetoken|sedebugprivilege"
                        r"|\bwhoami\b|\bnet1?(?:\.exe)?\s+(?:user|group|localgroup|accounts)\b|\bnltest\b|\bquser\b"
                        r"|invoke-expression|\biex\b|downloadstring|downloadfile|net\.webclient|invoke-webrequest"
                        r"|start-bitstransfer|(?<![\w-])[-/](?:e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{16,}", re.I)
# What cmd and PowerShell drop before running a word: carets, backticks, quotes, and
# '+' joins of quoted pieces (del^ete, "dele"te, 'de'+'lete').
_SPLICE = re.compile(r"['\"]\s*\+\s*['\"]")
_ESCAPE = re.compile(r"[\^`'\"]")


def _plain(cmd: str) -> str:
    return _ESCAPE.sub("", _SPLICE.sub("", cmd))


def _norm_sha256(cmd: str) -> str:
    return hashlib.sha256(" ".join(cmd.lower().split()).encode()).hexdigest()


def matches(rule: dict, e, art: str | None = None, rows=None, memo=None) -> bool:
    """`rows`: every distinct row of a folded episode ({details, ev_proc, ev_cmdline}),
    or False when the episode held more distinct rows than the mapper kept. A rule that
    reads a row's content then matches only when it matches EVERY row, so one benign
    row never lowers the real detection folded beside it. `memo`: what was read off
    e.attrs, shared by the rules tried on one entity (apply_entity)."""
    w = rule.get("when") or {}
    if rows is not None and _prep(w)["rows"]:
        if rows is False:
            return False
        # A row's own cut verdict, never the example row's: a short folded row inherited
        # cmd_cut=False from a long whole one and its injected " ¦ Zzz: " went unread
        # (2026-12-16 review round 5). Rows of an older mapper carry no key: read their own.
        return _matches(w, e, art, e.attrs or {}, memo) \
            and all(_matches(w, e, art, {**(e.attrs or {}), "truncated": None, "cmd_cut": None, **r})
                    for r in rows)
    return _matches(w, e, art, e.attrs or {}, memo)


# A rule's `when`, lower-cased and compiled once: re-reading it cost more than the test
# itself, 22 rules x 130k entities on a 69-host case (round 12). Keyed by id() with the
# dict kept, so a reused id never returns another rule's form. A broken part raises here,
# inside the caller's try, and the rule is skipped as before.
# shortcut: never emptied -- one entry per catalogue load; bound it if rules ever churn.
_PREP: dict = {}


def _prep(w: dict) -> dict:
    hit = _PREP.get(id(w))
    if hit is not None and hit[0] is w:
        return hit[1]

    def rx(d):
        return [(a, re.compile(x, re.I)) for a, x in (d or {}).items()]
    p = {"art": [_glob(g) for g in _words(w["artifact"])] if "artifact" in w else None,
         "type": set(_words(w["type"])) if "type" in w else None,
         "flags": set(_words(w["flags_any"])) if "flags_any" in w else None,
         "words": [(a, _words(x)) for a, x in (w.get("attr_words") or {}).items()],
         "attr_rx": rx(w.get("attr_regex")), "path_rx": rx(w.get("path_regex")),
         "rows": _reads_row(w), "cmd": bool(_COMMAND_KEYS & set(w)),
         "cmd_whole": bool((_COMMAND_KEYS - {"command_shows"}) & set(w)),
         "shows": re.compile(w.get("command_shows") or "", re.I),
         "lacks": re.compile(w["command_lacks"], re.I) if "command_lacks" in w else None,
         "is": re.compile(w["command_is"], re.I) if "command_is" in w else None,
         "sha": set(_words(w["command_sha256"])) if "command_sha256" in w else None}
    _PREP[id(w)] = (w, p)
    return p


def _matches(w: dict, e, art, attrs, memo=None) -> bool:
    # Every test below is a pure AND, so their order changes no answer -- only the cost:
    # the cheap ones run first (round 12: the field-ambiguity read ran for every rule on
    # every entity, 22 x 130k Details parses on a 69-host case). `memo` holds what was read
    # off these attrs for an earlier rule; the attrs do not change between rules.
    p = _prep(w)
    m = {} if memo is None else memo
    if p["art"] is not None:
        art = (art if art is not None else _artifact_of(e)).lower()
        if not any(g.match(art) for g in p["art"]):
            return False
    if p["type"] is not None and e.type not in p["type"]:
        return False
    if p["flags"] is not None:
        if "flags" not in m:
            m["flags"] = {str(f).lower() for f in e.flags or []}
        if not p["flags"] & m["flags"]:
            return False
    for attr, words in p["words"]:
        k = ("low", attr)
        if k not in m:
            m[k] = str(attrs.get(attr) or "").lower()
        val = m[k]
        if not val or not any(x in val for x in words):
            return False
    for attr, r in p["attr_rx"]:
        if not r.search(str(attrs.get(attr) or "")):
            return False
    for attr, r in p["path_rx"]:                      # the path in one spelling (norm_path)
        k = ("path", attr)
        if k not in m:
            m[k] = norm_path(attrs.get(attr))
        if not r.search(m[k]):
            return False
    # A field named twice (or a command not followed at once by Proc): which copy is the
    # logged one is unknown -- parse_details keeps the first, which may be the attacker's
    # `¦ Proc: <a trusted path>` -- so no rule reading the row's fields lowers it (round 9).
    if p["rows"]:
        if "amb" not in m:
            m["amb"] = _ambiguous_fields(attrs)
        if m["amb"]:
            return False
    # The claim a rule's NAME makes is absent from the command the row recorded
    # (`command_lacks`): a row with no command says nothing either way and never matches.
    # `command_shows`: what the rule fires on is in that text -- a text cut (the mapper
    # keeps 2,000 characters) before it may hold the claim further on, so it is unknown.
    # 2026-12-15 review: a lowering never infers absence from text it cannot fully read
    # -- a command cut for display, one part of a split script block, or obfuscated
    # (del^ete, "dele"te, %x:~0,2%). `command_is`: the WHOLE command is a harmless shape
    # (fullmatch). `command_sha256`: the whole command, whitespace-collapsed and lower
    # case, is one of these known texts (a known fragment matched with anything appended).
    if p["cmd"]:
        if "own" not in m:
            m["own"] = own_text(attrs)
        cmd, whole = m["own"]
        if not cmd or not p["shows"].search(cmd):
            return False
        if p["cmd_whole"] and not whole:
            return False
        if p["lacks"] is not None and (_UNREADABLE.search(cmd) or _OFFENSIVE.search(cmd)
                                       or p["lacks"].search(cmd) or p["lacks"].search(_plain(cmd))):
            return False
        if p["is"] is not None and (_UNREADABLE.search(cmd) or not p["is"].fullmatch(cmd.strip())):
            return False
        if p["sha"] is not None and _norm_sha256(cmd) not in p["sha"]:
            return False
    if "check" in w:
        fn = CHECKS[w["check"]]                         # unknown name: KeyError -> skipped
        if not fn(*[attrs.get(a) for a in w.get("args") or []]):
            return False
    return True


# The top anomaly of each level (severity.from_anomaly's bands).
_LEVEL_TOP = {"informational": 0, "low": 9, "medium": 19, "high": 99, "critical": 10 ** 9}


def apply_entity(e, rules=None, errors=None):
    """Weigh one entity by the first rule that matches it; returns the entity."""
    cat = rules if rules is not None else load()
    # Read once and dropped: the rows are only for judging, not for the stored graph.
    rows = (e.attrs or {}).pop("detail_rows", None) if isinstance(e.attrs, dict) else None
    art = _artifact_of(e).lower()              # once per entity, not once per rule
    memo: dict = {}                            # what the rules read off e.attrs, read once
    # Which rules can apply to this artifact at all, worked out once per artifact:
    # 204k logon rows then cost one dict lookup, not nine rule checks each. The entity
    # type too: 11k process entities were tried against 22 event-only rules (round 12).
    byart = cat.setdefault("_by_artifact", {})
    candidates = byart.get((art, e.type))
    if candidates is None:
        candidates = byart[(art, e.type)] = [
            r for r in cat.get("entity_rules") or []
            if ("artifact" not in (r.get("when") or {})
                or any(_glob(g).match(art) for g in _words(r["when"]["artifact"])))
            and ("type" not in (r.get("when") or {}) or e.type in _words(r["when"]["type"]))]
    for rule in candidates:
        try:
            if not matches(rule, e, art, rows, memo):
                continue
        except Exception as x:                          # noqa: BLE001 -- a broken rule, not the fuse
            if errors is not None:
                errors.setdefault(rule.get("id", "?"), f"{type(x).__name__}: {x}"[:200])
            continue
        then = rule.get("then") or {}
        before = e.severity
        if then.get("step_down"):
            # One level down, the anomaly capped to that level's top: the rule knows only
            # that the row shows less than the detection's name says.
            new_sev = sev.LEVELS[max(0, sev.rank(before) - 1)]
            new_anom = min(int(e.anomaly or 0), _LEVEL_TOP[new_sev])
        elif "anomaly" in then:
            new_anom = int(then["anomaly"])
            new_sev = sev.from_anomaly(new_anom)
        else:
            new_anom, new_sev = e.anomaly, str(then.get("severity") or e.severity)
        if before == "critical" and sev.rank(new_sev) < sev.rank(before) \
                and not rule.get("allow_lower_critical"):
            return e
        # A rule that explains ordinary activity only ever LOWERS: one that set
        # anomaly 1 lifted an informational "WinRM session created" to low.
        if then.get("only_lower") and sev.rank(new_sev) > sev.rank(before):
            return e
        e.anomaly, e.severity = new_anom, new_sev
        flags = [f for f in e.flags or [] if f not in set(then.get("remove_flags") or [])]
        e.flags = flags + [f for f in then.get("add_flags") or [] if f not in flags]
        e.attrs = dict(e.attrs or {})
        if then.get("title_suffix") and e.attrs.get("title"):
            # Every row built from it (its own, a burst, a fold) says what the row shows.
            old = str(e.attrs["title"])
            e.attrs["title"] = old + then["title_suffix"]
            if str(e.label or "").startswith(old):
                e.label = e.attrs["title"] + e.label[len(old):]
        e.attrs["weighting"] = {"rule": rule.get("id"), "from": before, "to": new_sev,
                                "reason": rule.get("reason") or ""}
        return e
    return e


# --------------------------------------------------------------- pattern rules

def apply_patterns(g, rules=None, errors=None) -> dict:
    """Run every pattern rule over the graph; {rule id: rows changed}."""
    cat = rules if rules is not None else load()
    done = {}
    # What a pattern reads off an entity, read once for the whole pass: patterns change
    # rows, never an entity (round 12). Gone when the pass ends, so nothing goes stale.
    g.__dict__["_pattern_memo"] = {}
    try:
        for rule in cat.get("pattern_rules") or []:
            try:
                done[rule.get("id")] = int(_PATTERNS[rule["pattern"]](g, dict(rule.get("params") or {})) or 0)
            except Exception as x:                      # noqa: BLE001
                if errors is not None:
                    errors.setdefault(rule.get("id", "?"), f"{type(x).__name__}: {x}"[:200])
    finally:
        g.__dict__.pop("_pattern_memo", None)
    return done
