"""Content rules over detection rows the case already fused (rules audit, batch 5).

A rule NAME is not evidence: "T1059.001-..." in a DetectRaptor rule name made rows
high on its own, and the fix lowers those to medium. What keeps a real attack high
is what the command itself says. These passes read the command text a row already
carries (Hayabusa `ev_cmdline`/`details`, PSReadline `command`, fold variants):

  MR-1  PowerShell that runs downloaded code, plain or behind base64/-EncodedCommand.
  MR-2  Commands that destroy the means of recovery (shadow copies, backup catalogue,
        boot recovery).
  MR-3  Credential dumping: LSASS memory (comsvcs MiniDump, procdump -ma), the SAM /
        SECURITY / SYSTEM hives, the AD database (ntdsutil ifm).

A row that already shows the record is raised and retitled in place (one record,
one row). A record no row shows yet gets a new `derived` row, so a burst can still
count it as a member (_coordinated_activity skips derived rows when it decides what
is "already shown").
"""
from __future__ import annotations

import base64
import binascii
import bisect
import collections
import functools
import re
import zlib

from . import keys
from . import secret_args
from . import severity as sev
from . import weighting as _weighting
from .correlate import _assets_of, _fid, _host_label
from .mappers import details as DET
from .schema import Finding

_MAX_DECODED = 64 * 1024      # ALL decoded text of one row (every blob, every depth); the rest is cut
_MAX_DEPTH = 3                # encoded command inside an encoded command (seen on a real test run)
_MAX_BLOBS = 20
# What resolving a text may add to it: 4x the text plus 8 KB, never more than 128 KB. A 30 KB
# `set a=<15 KB> & echo %a%%a%...` resolved to 71 MB and `iex ('{0}'*k -f 'A'*L)` to 71 MB in
# 177 s; six such rows took a fuse 118 s and 559 MB (2026-12-16 round 9). Past the budget
# the text is unreadable: MR-1 reads it as code built at run time, never as nothing.
_MAX_GROWTH = 128 * 1024


class _TooBig(Exception):
    """Resolving one construct would grow the text past _MAX_GROWTH."""


def _room(n: int) -> None:
    if n > _MAX_GROWTH:
        raise _TooBig

# PowerShell takes any prefix of -EncodedCommand (-e, -en, -enc ...) or -ec, with - or /
# or a Unicode dash; the flag word is checked in _expand (llm_sim._decode_ps does the
# same for the model's copy, -EncodedCommand only).
_ENC_ARG = re.compile(r"(?i)(?<![\w-])[-/\u2013\u2014\u2015](e\w*)\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})")
_FROM_B64 = re.compile(r"(?i)frombase64string\(\s*[\"']([A-Za-z0-9+/\s]{16,}={0,2})[\"']")

# Execute + fetch, close together. Two words anywhere in a 50 KB script block are
# not a cradle (a module can mention both a thousand lines apart). Piping into a new
# PowerShell runs what it reads (`... | powershell -`).
_EXEC = re.compile(r"(?i)\biex\b|invoke-expression|\.invoke\(|scriptblock\]::create\(|\.invokescript\("
                   r"|\|\s*(?:powershell|pwsh)(?:\.exe)?\b")
_FETCH = re.compile(r"(?i)downloadstring|downloaddata|downloadfile|net\.webclient|invoke-webrequest"
                    r"|invoke-restmethod|\b(?:iwr|irm)\s|reflection\.assembly\]::load|start-bitstransfer"
                    r"|\b(?:curl|wget)(?:\.exe)?\s|net\.http\.httpclient|webrequest\]::create")
_NEAR = 300


# ----------------------------------------------------------------- what the shells run
# Round 7 (2026-12-16): every content rule read the command as written, so the documented
# obfuscations (Invoke-DOSfuscation, Invoke-Obfuscation) hid a real attack: `v^ssadmin`,
# `& ('ie'+'x')`, `.( $env:ComSpec[4,15,25]-Join'')`, `%COMSPEC:~11,1%`. _deobf rewrites
# what cmd and PowerShell would resolve before running a word; what needs a run-time value
# stays as written (and MR-1 reads it as "built at run time", never as text).

# Windows' default values, so a substring of one reads as cmd/PowerShell would read it.
_ENV = {"comspec": r"C:\Windows\system32\cmd.exe", "windir": r"C:\Windows", "systemroot": r"C:\Windows",
        "systemdrive": "C:", "programdata": r"C:\ProgramData", "allusersprofile": r"C:\ProgramData",
        "public": r"C:\Users\Public", "programfiles": r"C:\Program Files",
        "programfiles(x86)": r"C:\Program Files (x86)", "programw6432": r"C:\Program Files",
        "commonprogramfiles": r"C:\Program Files\Common Files", "os": "Windows_NT",
        "driverdata": r"C:\Windows\System32\Drivers\DriverData",
        "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"}
_PS_VARS = {"shellid": "Microsoft.PowerShell", "pshome": r"C:\Windows\System32\WindowsPowerShell\v1.0",
            "verbosepreference": "SilentlyContinue"}
_CMD_SET = re.compile(r'(?i)\bset\s+"?([a-z_]\w*)=([^&|\r\n"]*)')
_CMD_VAR = re.compile(r"(?i)([%!])([a-z_][\w()]*)(:~-?\d+(?:,-?\d+)?|:[^=%!:]+=[^%!]*)?\1")

_LIT = r"(?:'(?:[^']|'')*'|\"[^\"`$]*\")"
_LITS = rf"{_LIT}(?:\s*,\s*{_LIT})*"


def _val(lit: str) -> str:
    return lit[1:-1].replace("''", "'") if lit[0] == "'" else lit[1:-1]


def _q(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


def _items(s: str) -> list:
    return [_val(x) for x in re.findall(_LIT, s)]


def _cmd_vars(t: str):
    """The substitution for cmd's %v%, !v!, %v:~a,b% and %v:x=y% in `t`, for variables `set`
    on this line or Windows' defaults; any other variable stays as written (unreadable)."""
    env = dict(_ENV)
    env.update((m.group(1).lower(), m.group(2)) for m in _CMD_SET.finditer(t))

    def sub(m):
        v, op = env.get(m.group(2).lower()), m.group(3)
        if v is None:
            return m.group(0)
        if not op:
            return v
        if op.startswith(":~"):
            n = [_int(x) for x in op[2:].split(",")]
            if None in n:
                return m.group(0)
            a = max(len(v) + n[0], 0) if n[0] < 0 else n[0]
            b = len(v) if len(n) == 1 else (len(v) + n[1] if n[1] < 0 else a + n[1])
            return v[a:b]
        old, _, new = op[1:].partition("=")
        old = old.lstrip("*")
        _room(len(v) + (v.lower().count(old.lower()) * len(new) if old else 0))
        return re.sub(re.escape(old), lambda _m: new, v, flags=re.I)
    return sub


def _int(x: str):
    """int(x) for a literal of a sane size, else None. `[char]` + 4,500 digits raised
    ValueError (int's digit limit) and stopped all three rule passes at that row
    (2026-12-16 overnight review): a number that long is unreadable text, never a value."""
    x = x.strip()
    if len(x.lstrip("+-")) > 12:
        return None
    try:
        return int(x, 16) if x.lower().lstrip("+-").startswith("0x") else int(x)
    except ValueError:
        return None


def _chr(x: str):
    n = _int(x)
    return _q(chr(n)) if n is not None and 32 <= n < 127 else None


def _pick(v: str, spec: str):
    """v[spec] for `1`, `4,15,25`, `2..0`, `-1`; None when unreadable or out of range."""
    out = []
    for part in spec.split(","):
        a, _, b = part.strip().partition("..")
        lo, hi = _int(a), _int(b) if b else _int(a)
        if lo is None or hi is None:
            return None
        for i in (range(lo, hi + 1) if hi >= lo else range(lo, hi - 1, -1)):
            if not -len(v) <= i < len(v):
                return None
            out.append(v[i])
        _room(4 * len(out))
    return out


def _list(vals) -> str:
    return _q(vals[0]) if len(vals) == 1 else "(" + ",".join(_q(c) for c in vals) + ")"


_FMT_ITEM = re.compile(r"\{(\d{1,6})(?:,[^}]*)?(?::[^}]*)?\}")


def _fmt(fmt: str, args: list) -> str:
    _room(len(fmt) + sum(len(args[i]) for i in map(int, _FMT_ITEM.findall(fmt)) if i < len(args)))
    return _FMT_ITEM.sub(lambda k: args[int(k.group(1))] if int(k.group(1)) < len(args) else k.group(0), fmt)


def _join(sep: str, items: list) -> str:
    _room(len(sep) * len(items) + sum(map(len, items)))
    return sep.join(items)


def _known_var(m):
    name = m.group(1).lower()
    v = _ENV.get(name[4:]) if name.startswith("env:") else _PS_VARS.get(name)
    return m.group(0) if v is None else _q(v)


def _char_list(m):
    cs = [_chr(x.strip()) for x in m.group(1).split(",")]
    return "(" + ",".join(cs) + ")" if all(cs) else m.group(0)


def _indexed(m):
    p = _pick(_val(m.group(1)), m.group(2))
    return _list(p) if p else m.group(0)


# PowerShell's string building, each rewritten to the literal it yields (repeated until
# nothing changes): [char] codes, indexing a known value, '+' joins, -f reorders, -join.
_PS_STEPS = (
    (re.compile(r"(?i)\[char\]\s*\(?\s*(0x[0-9a-f]+|\d+)\s*\)?"), lambda m: _chr(m.group(1)) or m.group(0)),
    (re.compile(r"(?i)\[char\[\]\]\s*\(\s*((?:0x[0-9a-f]+|\d+)(?:\s*,\s*(?:0x[0-9a-f]+|\d+))*)\s*\)"),
     _char_list),
    (re.compile(r"(?i)\$(env:[\w()]+|shellid|pshome|verbosepreference)(?:\.tostring\(\))?(?=\s*\[)"), _known_var),
    (re.compile(r"(?i)\[string\]\s*\$(verbosepreference)\b"), _known_var),
    (re.compile(r"(?i)\(\s*(?:get-variable|gv|get-childitem|gci|dir|ls|get-item|gi)\s+['\"]?(?:variable:)?"
                r"\*?mdr\*['\"]?\s*\)\.name"), lambda m: _q("MaximumDriveCount")),
    (re.compile(rf"\(\s*({_LIT})\s*\)(?=\s*\[)"), lambda m: m.group(1)),
    (re.compile(rf"({_LIT})\s*\[\s*(-?\d+(?:\s*(?:,|\.\.)\s*-?\d+)*)\s*\]"),
     _indexed),
    (re.compile(rf"({_LIT})\s*\+\s*({_LIT})"), lambda m: _q(_val(m.group(1)) + _val(m.group(2)))),
    (re.compile(rf"\(\s*({_LITS})\s*\)\s*\+\s*({_LIT})"),
     lambda m: "(" + m.group(1) + "," + m.group(2) + ")"),
    (re.compile(rf"(?i)\(\s*({_LIT})\s*-f\s*({_LITS})\s*\)"),
     lambda m: "(" + _q(_fmt(_val(m.group(1)), _items(m.group(2)))) + ")"),
    # (?!(?<=\s)\s): never from inside a run of spaces, which its first space already tried
    # (32 KB of spaces before a paren cost 6 s, round 10).
    (re.compile(rf"(?i)(?!(?<=\s)\s)\(?\s*({_LITS})\s*\)?\s*-join\s*({_LIT})"),
     lambda m: _q(_join(_val(m.group(2)), _items(m.group(1))))),
    (re.compile(rf"(?i)([(=,;&|{{]\s*)-join\s*\(?\s*({_LITS})\s*\)?"),
     lambda m: m.group(1) + _q("".join(_items(m.group(2))))),
    (re.compile(rf"(?i)\[string\]::join\(\s*({_LIT})\s*,\s*\(?\s*({_LITS})\s*\)?\s*\)"),
     lambda m: _q(_join(_val(m.group(1)), _items(m.group(2))))),
    # ('x') that is not a call's argument list is the literal itself
    (re.compile(rf"(?<![\w)\]'\"])\(\s*({_LIT})\s*\)"), lambda m: m.group(1)),
    # & 'iex', .'DownloadString'(: a quoted name in call position is that name
    (re.compile(r"([&.])\s*(?:'([\w.\\:-]+)'|\"([\w.\\:-]+)\")"), lambda m: m.group(1) + (m.group(2) or m.group(3))),
)
_PS_HINT = re.compile(r"[+\[]|-f\b|-join\b|\(\s*['\"]|[&.]\s*['\"]", re.I)


# What the literal reads of _PS_STEPS may scan for one text. They are tried from every quote,
# and a '...' read runs through '' pairs and a literal list to its end: `iex` + 32 KB of '
# took 48 s, a 32 KB ('a','a',...) 5 s (round 10). Past this the text is unreadable, as past
# _MAX_GROWTH. shortcut: a budget, not a single-pass literal tokenizer -- the retries inside
# literals are what resolve `# don't` + ('i','e','x') -join '' today; write one if real
# scripts (a list of thousands of strings) start hitting the budget.
_LIT_WORK = 2_000_000                   # over all rounds of one text


_LIST_NEXT = re.compile(r"\s*,\s*(?=['\"])")


def _literal_work(t: str) -> int:
    """How many characters the literal reads (_LIT, _LITS) scan when tried from every quote
    of `t`: one pass over the quotes from the end. 0 when they are too few to matter."""
    n = len(t)
    if (t.count("'") + t.count('"')) * n <= _LIT_WORK // 12:     # each of 12 rounds' reads
        return 0
    sq = [m.start() for m in re.finditer("'", t)]
    # stop[k]: where a '...' body read ends when the next ' it meets is sq[k] ('' runs on)
    stop = [n] * (len(sq) + 2)
    for k in range(len(sq) - 1, -1, -1):
        stop[k] = stop[k + 2] if k + 1 < len(sq) and sq[k + 1] == sq[k] + 1 else sq[k]
    ends = {i: stop[k + 1] for k, i in enumerate(sq)}
    after = n                           # a "..." read stops at the next ", ` or $
    for i in sorted((m.start() for m in re.finditer("[\"`$]", t)), reverse=True):
        if t[i] == '"':
            ends[i] = after
        after = i
    reach, work = {}, 0
    for i in sorted(ends, reverse=True):
        e = r = ends[i]
        if e < n and t[e] == t[i]:      # a whole literal: a list read goes on past `, `
            m = _LIST_NEXT.match(t, e + 1)
            if m:
                r = max(e, reach.get(m.end(), e))
        reach[i] = r
        work += r - i
    return work


def _deobf(text: str) -> str:
    return _deobf_capped(text)[0]


@functools.lru_cache(maxsize=512)
def _deobf_capped(text: str) -> tuple:
    """(what cmd and PowerShell would run, whether resolving it hit the budget). Variables,
    carets, backticks, a quote pair inside a word (vss"adm"in, "delete"), and PowerShell's
    string building resolved. Faithful, not a guess: what needs a run-time value is left as
    written, and so is what would grow the text past its budget (_MAX_GROWTH)."""
    left, capped = [min(3 * len(text) + 8192, _MAX_GROWTH)], [False]

    def bounded(rx, fn, t):
        def one(m):
            if capped[0]:                       # over budget once: the rest stays as written
                return m.group(0)
            try:
                r = fn(m)
            except _TooBig:
                r = None
            grow = len(r) - (m.end() - m.start()) if r is not None else 0
            if r is None or grow > left[0]:
                capped[0] = True
                return m.group(0)
            left[0] -= grow
            return r
        return rx.sub(one, t)

    t = bounded(_CMD_VAR, _cmd_vars(text), text) if ("%" in text or "!" in text) else text
    t = re.sub(r"\^(.?)", r"\1", t, flags=re.S) if "^" in t else t
    t = re.sub(r"`(?=\w)", "", t) if "`" in t else t
    spent = 0
    for _ in range(12):
        if capped[0] or not _PS_HINT.search(t):
            break
        spent += _literal_work(t)
        if spent > _LIT_WORK:                   # unreadable: MR-1's "built at run time"
            capped[0] = True
            break
        before = t
        for rx, fn in _PS_STEPS:
            t = bounded(rx, fn, t)
        if t == before:
            break
    # cmd drops quotes around a word ("delete" "shadows", vss"adm"in); a quoted text with a
    # space or another quote in it is left alone (it is one argument, or PowerShell's string)
    return (re.sub(r"\"([^\"'\s]*)\"", r"\1", t) if '"' in t else t), capped[0]


def _texts(e) -> list:
    """The command text a row carries. Parent command lines are left out: a child's
    row must not inherit what its parent ran (a renamed copy started by an encoded
    script is not itself the download)."""
    a = e.attrs or {}
    out = [a.get("ev_cmdline"), a.get("command"), a.get("cmdline")]
    d = a.get("details")
    if d:
        pd = DET.parse_details(str(d))
        out += ([v for k, v in pd.items() if not k.startswith("parent")] if pd else [d])
        # A field named twice, or the command not followed at once by Proc: where the
        # attacker's text ends is unknown, so the whole Details is read too (a payload
        # followed by " ¦ Cmdline: <a fleet routine>" read as that routine, round 9).
        if pd and DET.cut_by_delimiter(d):
            out.append(d)
    out += [v.get("text") for v in a.get("variants") or [] if isinstance(v, dict)]
    return list(dict.fromkeys(str(t) for t in out if t))


def _b64(blob: str, context: str, limit: int = _MAX_DECODED) -> str:
    """Decoded text of one blob (at most `limit` bytes), '' when it is not base64.
    -EncodedCommand is always UTF-16LE; FromBase64String may hold UTF-16, UTF-8 or
    gzip/deflate bytes."""
    s = re.sub(r"\s+", "", blob)
    s = s[:len(s) // 4 * 4]               # a truncated row: decode what is whole
    try:
        raw = base64.b64decode(s)
    except (binascii.Error, ValueError):
        return ""
    if raw[:2] == b"\x1f\x8b" or "deflatestream" in context.lower():
        try:
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS if raw[:2] == b"\x1f\x8b" else -15
                                     ).decompress(raw, limit)   # capped: no zip bomb
        except zlib.error:
            pass
    raw = raw[:limit]
    if len(raw) > 3 and raw[1::2].count(0) >= len(raw) // 4:
        return raw.decode("utf-16le", "replace")
    return raw.decode("utf-8", "replace")


def _expand(text: str) -> str:
    return _expand_capped(text)[0]


@functools.lru_cache(maxsize=512)
def _expand_capped(text: str) -> tuple:
    """(`text` (as the shells resolve it, _deobf) with every base64 blob replaced by what it
    decodes to, nested blobs included, whether resolving hit a budget). '' when nothing
    decoded. In place, so an `iex` outside a blob stays next to the download inside it; a
    FromBase64String('...') loses its quotes too, or the decoded code reads as a string.
    Depth, count and the decoded total are capped: an 877-character -enc whose script
    gunzips a blob decoded to 20 x 64 KB and cost 12 s per reader (round 9)."""
    (out, capped), seen, any_, budget = _deobf_capped(text), set(), False, _MAX_DECODED
    for _ in range(_MAX_DEPTH):
        edits = []
        for rx in (_ENC_ARG, _FROM_B64):
            for m in rx.finditer(out):
                blob = m.group(m.lastindex)
                if rx is _ENC_ARG and not (m.group(1).lower() == "ec"
                                           or "encodedcommand".startswith(m.group(1).lower())):
                    continue                    # -Encoding, -ErrorAction ...: not a blob
                if blob in seen:
                    continue
                if len(seen) >= _MAX_BLOBS or budget <= 0:
                    capped = True                   # a blob left unread: never "nothing here"
                    continue
                seen.add(blob)
                d = _b64(blob, out, budget)
                budget -= len(d)
                head = d[:400]
                if d and sum(c.isprintable() or c.isspace() for c in head) >= 0.9 * len(head):
                    a, b = m.span(m.lastindex)
                    if rx is _FROM_B64:
                        a, b = a - 1, b + 1
                    edits.append((a, b, "\n" + d + "\n"))
        if not edits:
            break
        any_ = True
        for a, b, d in sorted(edits, reverse=True):
            if all(b <= x or a >= y for x, y, _ in edits if (x, y) != (a, b)):
                out = out[:a] + d + out[b:]
        out, c = _deobf_capped(out)              # a decoded script may be obfuscated in turn
        capped = capped or c
    return (out if any_ else ""), capped


_PRINT_WORD = r"(?:echo|write-(?:output|host|verbose|information|warning|debug))"
# A command that only prints its argument: what follows it is text, not code.
_PRINTS = re.compile(rf"(?i)(?:^|[\s;|&({{]){_PRINT_WORD}\s*\(?\s*$")
# What hands the next quoted string to something that runs it: iex, a script block, a new
# shell's -Command / -ArgumentList, the call or dot-source operator.
_RUNS_NEXT = re.compile(r"(?i)(?:\biex|invoke-expression|\]::create\(|\.invokescript\(|(?<!\S)-(?:c|command"
                        r"|argumentlist|scriptblock)|\bcmd(?:\.exe)?\s+/[ck]|(?<![\w$)\]])[&.])\s*\(?\s*$")
# Printed text that is then run: piped into anything but the screen, or written to a
# script (`echo reg save ... | cmd`, `Write-Output '...' > u.ps1`; `> howto.txt` stays text).
_SCRIPT_EXT = r"\.(?:bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta)\b"
# One place that hands the text before it on: a pipe into anything but the screen, or a
# redirect into a script; a redirect into any other file is checked for a later run. The
# name stops at the next redirect that is itself one (a 16 KB `>.>.` read cost 2.7 s from
# every `>`, round 10); `>a2>b.bat`'s inner `2>` is not, so it is crossed as before.
_HANDS_ON = re.compile(r"(?i)(?<!\|)\|(?!\|)\s*(?!out-(?:null|host|default)\b)\S"
                       rf"|(?<![\d>&])>{{1,2}}\s*[\"']?(?:[^\s&|>]|(?<=[\d>])>)*{_SCRIPT_EXT}")
_REDIRECT = re.compile(r"(?<![\d>&])>{1,2}\s*[\"']?([^\s&|;<>\"']+)")
_SEG_END = re.compile(r"[;\r\n&]")
_PIPE_OR_REDIRECT = re.compile(r"[|>]")


# A command that runs a file by name: started by name, call/start/-File/cmd /c, the call
# or dot-source operator, or renamed/copied to a script (group: the file's name).
_FILE = r"[\"']?(?:[^\s&|;<>\"'()]*[\\/])?([^\s&|;<>\"'\\/()]+)[\"']?"
_RUN_AT = re.compile(rf"(?i)(?:^|[&|;\r\n(])\s*(?:(?:call|start)\s+)?{_FILE}"
                     rf"|(?<!\S)(?:-file|/[ck])\s+{_FILE}|(?<![\w$])[&.]\s*{_FILE}"
                     rf"|\b(?:ren|rename|copy|move|mv|cp|copy-item|move-item|rename-item)\s+{_FILE}\s+\S*{_SCRIPT_EXT}")
_FED = re.compile(rf"<\s*{_FILE}")
_SHELL = re.compile(r"(?i)\b(?:cmd|powershell|pwsh)(?:\.exe)?\b")
_PIPED_TO_SHELL = re.compile(r"(?i)\|\s*(?:cmd|powershell|pwsh|iex|invoke-expression)\b")
_STATEMENT_END = re.compile(r"[&|;\r\n]")


def _stem(name: str) -> str:
    return name.rsplit(".", 1)[0].lower()


@functools.lru_cache(maxsize=64)
def _run_stems(text: str) -> dict:
    """A file's name without extension -> where the last command of `text` that runs it
    starts: the forms of _RUN_AT, a file fed to a shell's input (`cmd < a.txt`), or a
    statement that names it and is piped into a shell or iex (`type a.txt | cmd`). One
    pass per text, whatever the number of redirects (round 9)."""
    out: dict = {}

    def put(name, at):
        k = _stem(name)
        out[k] = max(out.get(k, -1), at)

    for m in _RUN_AT.finditer(text):
        put(m.group(m.lastindex), m.start())
    starts = [m.end() for m in _STATEMENT_END.finditer(text)]

    def statement(pos):
        k = bisect.bisect_right(starts, pos) - 1
        return starts[k] if k >= 0 else 0
    shells = [m.start() for m in _SHELL.finditer(text)]
    for m in _FED.finditer(text):
        k = bisect.bisect_left(shells, statement(m.start()))
        if k < len(shells) and shells[k] < m.start():
            put(m.group(1), m.start())
    for m in _PIPED_TO_SHELL.finditer(text):
        s = statement(m.start())
        for f in re.finditer(_FILE, text[s:m.start()]):
            put(f.group(1), s)
    return out


@functools.lru_cache(maxsize=4096)
def _last_hand_on(text: str, e: int) -> int:
    """Where the last hand-on of the statement ending at `e` is, -1 if none. Once per
    statement: a scan from every quote to the statement's end was quadratic (round 9)."""
    last = -1
    for m in _PIPE_OR_REDIRECT.finditer(text, max(text.rfind(c, 0, e) for c in ";\r\n&") + 1, e):
        c = m.start()
        if _HANDS_ON.match(text, c, e):
            last = c
            continue
        r = _REDIRECT.match(text, c, e)
        stem = r and _stem(re.split(r"[\\/]", r.group(1))[-1])
        if stem and _run_stems(text).get(stem, -1) >= r.end():
            last = c
    return last


def _consumed(text: str, at: int) -> bool:
    """The printed text from `at` is run after all: piped on, saved as a script, or written
    to a file that a later command on the line runs (`echo reg save ... > a.txt & cmd <
    a.txt`, `... > a.txt & ren a.txt a.cmd & a.cmd`, round 9). `> notes.txt & type
    notes.txt` stays text."""
    e = _SEG_END.search(text, at)
    e = e.start() if e else len(text)
    if text.find("|", at, e) < 0 and text.find(">", at, e) < 0:     # the common case, cheap
        return False
    return _last_hand_on(text, e) >= at


_EXEC_VAR = re.compile(r"(?i)(?:\biex|invoke-expression(?:\s+-\w+)?|\]::create\(|\.invokescript\(|(?<!\S)-(?:c|command"
                       r"|argumentlist|scriptblock)|\bcmd(?:\.exe)?\s+/[ck]|(?<![\w$])&)\s*[(\"]?\s*\$(\w+)\b"
                       r"|\$(\w+)\s*\)?\s*\|\s*(?:iex|invoke-expression|(?:powershell|pwsh|cmd)(?:\.exe)?)\b")


_LINE_END = re.compile(r"[\r\n&|]")


_PARENS = re.compile(r"[()]")


@functools.lru_cache(maxsize=64)
def _closers(text: str) -> dict:
    """Each `(` of `text` -> the index just past its `)`, in one pass: a scan per execute
    word to its close was quadratic over nested `iex (iex (...` (round 9)."""
    out, open_ = {}, []
    for m in _PARENS.finditer(text):
        if m.group() == "(":
            open_.append(m.start())
        elif open_:
            out[open_.pop()] = m.end()
    return out


def _close_paren(text: str, at: int) -> int:
    """Index just past the `)` closing the `(` at `at` (len(text) when unclosed)."""
    return _closers(text).get(at, len(text))


def _single_quoted_is_text(text: str, i: int, j: int, run_vars: set, s: int) -> bool:
    """The '...' at text[i:j+1] is text, not code. It is code when handed to something
    that runs it (iex '...', -ArgumentList '...', $c = '...'; iex $c), or when it is an
    argument of a program (`rundll32 'comsvcs.dll,MiniDump' ...`, schtasks /tr '...').
    Text: an operator's or parameter's value (-like '...', -Pattern '...'), an assignment
    nothing runs, a method's argument, or what a print command prints (unless that is
    piped on or run, _consumed). `iex '...'` was a text-only row (round 7). `s`: where the
    quote's statement starts. Read without copying the statement: a 10 KB line of quotes
    re-split its whole prefix per quote and cost 14 s (round 9)."""
    before = text[max(0, i - 80):i]
    if _RUNS_NEXT.search(before):
        return False
    a = re.search(r"\$(\w+)\s*=\s*$", before)
    if a:
        return a.group(1).lower() not in run_vars
    first = _FIRST_WORD.match(text, s, i).group(1)
    if not first or re.fullmatch(_PRINT_WORD, first.lstrip("(@"), re.I):
        return not _consumed(text, j + 1)             # a bare string statement prints itself
    k = i
    while k > s and text[k - 1].isspace():
        k -= 1
    last = max(text.rfind(c, s, k) for c in " \t\v\f") + 1
    return text[k - 1] in "(,=+" or text[max(last, s)] == "-"


_FIRST_WORD = re.compile(r"\s*(\S*)")
_STATEMENT = re.compile(r"[;\r\n|&{}]")
_ECHO = re.compile(r"(?i)\s*@?echo\b")


@functools.lru_cache(maxsize=64)
def _literal_mask(text: str) -> str:
    """`text` with comments and quoted TEXT blanked (same length): what PowerShell would
    not run as code (_single_quoted_is_text; double-quoted strings only when printed).
    Other double quotes stay transparent: on a command line they wrap the -Command
    argument, and PowerShell expands what is inside them. A $(...) inside a printed string
    runs (`Write-Output "$(iex (iwr u))"` fetches and executes, 2026-12-15 third review),
    so it is masked as code, not blanked.
    shortcut: a scanner, not the PowerShell parser (parens inside a quote inside $(...)
    can miscount); upgrade to a tokenizer if that bites."""
    out, i, n, dq = list(text), 0, len(text), False
    run_vars = {(a or b).lower() for a, b in _EXEC_VAR.findall(text)} if "$" in text else set()
    starts = [m.end() for m in _STATEMENT.finditer(text)]     # where each statement starts
    while i < n:
        c = text[i]
        if c == "`":                                       # escape character
            i += 2
            continue
        if c == '"' and not dq and _PRINTS.search(text[max(0, i - 40):i]):
            j, subs = i + 1, []
            while j < n and text[j] != '"':
                if text.startswith("$(", j):
                    k = _close_paren(text, j + 1)
                    subs.append((j, k))
                    j = k
                    continue
                j += 2 if text[j] == "`" else 1
            j = min(j, n)
            if not _consumed(text, j + 1):
                out[i + 1:j] = " " * (j - i - 1)
                for a, b in subs:
                    out[a:b] = _literal_mask(text[a:b])
            i = j + 1
            continue
        if c == '"':
            dq = not dq
        elif not dq and c == "'":
            j = i + 1
            while j < n and not (text[j] == "'" and text[j + 1:j + 2] != "'"):
                j += 2 if text[j] == "'" else 1            # '' is a quote inside the string
            # Unclosed, or cmd's echo across & or |: to cmd a quote is a plain character
            # (`echo don't & reg save ...` runs the save; PowerShell would run nothing)
            k = bisect.bisect_right(starts, i) - 1
            s = starts[k] if k >= 0 else 0
            if j >= n or (_ECHO.match(text, s, i) and re.search(r"[&|]", text[i:j])):
                i += 1
                continue
            if _single_quoted_is_text(text, i, j, run_vars, s):
                out[i + 1:j] = " " * (j - i - 1)
            i = j + 1
            continue
        elif not dq and text.startswith("<#", i):
            j = text.find("#>", i + 2)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j + 2
            continue
        elif not dq and c == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in ";({"):
            # to the line's end, or to cmd's & or |: `#` is no comment to cmd, and
            # `whoami #x & reg save HKLM\SAM ...` runs the save (round 7)
            j = _LINE_END.search(text, i)
            j = j.start() if j else n
            out[i:j] = " " * (j - i)
            i = j
            continue
        i += 1
    return "".join(out)


def _statement_start(text: str, at: int) -> int:
    return max(text.rfind(";", 0, at), text.rfind("\n", 0, at)) + 1


def _exec_span(masked: str, m) -> tuple:
    """Where what an execute word runs lies: before it in its statement for `... | iex`
    and `(...).Invoke()`, else its argument: the parenthesised expression after it (to its
    close, however long), or the rest of the statement."""
    w = m.group(0).lower()
    if w.startswith("|") or w == ".invoke(" or masked[:m.start()].rstrip().endswith("|"):
        return _statement_start(masked, m.start()), m.start()
    k = m.end() - (1 if w.endswith("(") else 0)
    p = re.compile(r"\s*(?:-\w+\s*)?").match(masked, k).end()
    if masked[p:p + 1] == "(":
        return p, _close_paren(masked, p)
    e = re.compile(r"[;\r\n]").search(masked, p)
    return p, e.start() if e else len(masked)


def _assigned(masked: str, rx) -> set:
    """Variables assigned (in code) from a statement that `rx` matches."""
    return {m.group(1).lower() for m in re.finditer(r"\$(\w+)\s*=\s*([^;\r\n]*)", masked) if rx.search(m.group(2))}


def _reads(masked: str, a: int, b: int, names: set) -> bool:
    return bool(names) and any(v.lower() in names for v in re.findall(r"\$(\w+)", masked[a:b]))


def _cradle(text: str):
    """(the fetch-and-execute span of `text`, whether its execute word is code), or
    None. The words inside a comment or a quoted string are text, not execution:
    `Write-Output 'iex (iwr https://...)'` was a high download-and-execute (2026-12-15
    review). An execute word whose argument holds a fetch, or a variable assigned from
    one, is a cradle however far apart the words sit: padding or a comment between them
    hid it (round 7). Otherwise the two words must sit within _NEAR."""
    fetch = [m.start() for m in _FETCH.finditer(text)]
    if not fetch:
        return None
    hit, masked, fetched = None, None, None
    for m in _EXEC.finditer(text):
        masked = _literal_mask(text) if masked is None else masked
        if _EXEC.match(masked, m.start()):
            a, b = _exec_span(masked, m)
            fetched = _assigned(masked, _FETCH) if fetched is None else fetched
            inside = [p for p in fetch if a <= p < b and _FETCH.match(masked, p)]
            if inside or _reads(masked, a, b, fetched):
                lo = min(inside + [m.start()])
                return text[lo:max(inside + [m.end()]) + 120][:600], True
        near = [p for p in fetch if abs(p - m.start()) <= _NEAR]
        if near:
            lo, hi = min(near + [m.start()]), max(near + [m.end()])
            # Both words must be code: `iex $c  # was: ...DownloadString(u)` runs a local
            # file, the fetch is only in the comment (2026-12-15 second review).
            if _EXEC.match(masked, m.start()) and any(_FETCH.match(masked, p) for p in near):
                return text[lo:hi + 120], True
            hit = hit or (text[lo:hi + 120], False)
    return hit


# Run-time decoding: a key, a reversal by length, characters picked from a variable and
# joined with nothing between them. Lines joined with a separator are a script being
# assembled, not decoded (`[ScriptBlock]::Create($Lines -join "`n")`, 19 hosts) -- a
# slice of them too (`iex ($c[0..20] -join [Environment]::NewLine)`, round 9): an index
# list counts only through the empty -join it feeds.
_RUNTIME = re.compile(r"(?i)-bxor\b|\[char\]\s*\$|\[char\[\]\]\s*\$|frombase64string\(\s*\$|securestringtobstr"
                      r"|ptrtostring|\[array\]::reverse|-join\s*(?:''|\"\"|\(\s*''\s*\))|(?:^|[(=,;&|{])\s*-join\b"
                      r"|::join\(\s*(?:''|\"\")\s*,")


def _runtime(text: str):
    """The snippet where `text` runs code it builds at run time (an execute word, or a
    call operator on a computed name, over a run-time decoding), else None. Such a
    command cannot be read statically; it is never text and never dropped (round 7)."""
    if not (_EXEC.search(text) or re.search(r"[&.]\s*\(", text)) or not _RUNTIME.search(text):
        return None
    masked = _literal_mask(text)
    built = _assigned(masked, _RUNTIME)
    spans = [(m, _exec_span(masked, m)) for m in _EXEC.finditer(masked) if m.group(0).lower() != ".invoke("]
    spans += [(m, (m.end() - 1, _close_paren(masked, m.end() - 1)))
              for m in re.finditer(r"(?<![\w$)\]])[&.]\s*\(", masked)]
    for m, (a, b) in spans:
        if _RUNTIME.search(masked, a, b) or _reads(masked, a, b, built):
            return text[_statement_start(text, m.start()):b][:300]
    return None


def download_exec(e):
    """(decoded: bool, snippet, code: bool) when the row's command holds fetch-and-
    execute; code is False when the words sit only in a comment or a quoted string."""
    return _download_exec(e) if _hinted(e) else None


def _download_exec(e):
    text_only = None
    for t in _texts(e):
        r = _cradle(_deobf(t))
        if r and r[1]:
            return False, r[0], True
        x = _expand(t)
        d = _cradle(x) if x else None
        if d and d[1]:
            return True, d[0], True
        text_only = text_only or (r and (False,) + r) or (d and (True,) + d)
    return text_only


def runtime_exec(e):
    """The snippet of a row's command that runs code built at run time, else None."""
    return _runtime_exec(e) if _hinted(e) else None


def _runtime_exec(e):
    for t in _texts(e):
        if _deobf_capped(t)[1] or _expand_capped(t)[1]:
            return " ".join(t.split())[:300]     # too big to resolve: unreadable, never nothing
        for v in (_deobf(t), _expand(t)):
            s = v and _runtime(v)
            if s:
                return s
    return None


# MR-2. Each pattern is the destructive form only: `vssadmin create/list shadows`,
# `resize ... /maxsize=10%|UNBOUNDED|20GB` and `wbadmin start backup` never match.
_RECOVERY = (
    ("shadow copies deleted", re.compile(r"(?i)\bvssadmin(?:\.exe)?[\"']?\s+delete\s+shadows\b[^|&;\r\n]*")),
    # each scan stops at the next start word (`wmic shadowcopy ` x 3000 cost 2 s, round 10)
    ("shadow copies deleted", re.compile(r"(?i)\bwmic(?:\.exe)?[\"']?\s+(?:/\S+\s+)*shadowcopy\b"
                                         r"(?:(?!\bwmic(?:\.exe)?[\"']?\s+(?:/\S+\s+)*shadowcopy\b)[^|&;\r\n])*\bdelete\b[^|&;\r\n]*")),
    ("shadow copies deleted", re.compile(r"(?i)win32_shadowcopy\b[^\r\n]{0,120}?(?:\.delete\(\)|remove-ciminstance|remove-wmiobject)")),
    ("shadow storage shrunk", re.compile(r"(?i)\bvssadmin(?:\.exe)?[\"']?\s+resize\s+shadowstorage\b[^|&;\r\n]*?/maxsize[=:]\s*\d{1,3}\s*(?:mb|kb)\b")),
    ("backup catalogue deleted", re.compile(r"(?i)\bwbadmin(?:\.exe)?[\"']?\s+delete\s+(?:catalog|systemstatebackup)\b[^|&;\r\n]*")),
    ("boot recovery disabled", re.compile(r"(?i)\bbcdedit(?:\.exe)?[\"']?(?:(?!\bbcdedit)[^|&;\r\n])*?(?:recoveryenabled\s+(?:no|off|0)\b|bootstatuspolicy\s+ignoreallfailures)")),
)
# Deleting ONE copy (the oldest, or a named id) is what backup software does to make room.
# A WMI where / -Filter counts only when its predicate names one copy (an id, or one
# install date) and nothing widens it: `ID is not null` deletes every copy (2026-12-15
# review), and `ID like 'a%'`, `... or ...` or `InstallDate < x` pick many (second review).
_SELECTIVE = re.compile(r"(?i)/oldest\b|/shadow\s*=")
_ALL = re.compile(r"(?i)(?<!\S)[-/]all\b")
_PREDICATE = re.compile(r"(?i)(?:\bwhere\b|-filter\b)([^|&;\r\n]*)")
_ONE_COPY = re.compile(r"(?i)\b(?:(?:shadow)?id\s*(?:=|-eq\b)\s*[\"'\\]*\{?[0-9a-f]{8}-"
                       r"|installdate\s*(?:=|-eq\b)\s*[\"'\\]*\d{8})")
_WIDENS = re.compile(r"(?i)\b(?:or|like|not|null)\b|-(?:or|like|match|ne|lt|gt|le|ge|notlike)\b|!=|[<>]\s*[\"'\\]*\d")
_COMMENT = re.compile(r"<#.*?(?:#>|$)|(?<!\S)#[^\r\n]*", re.S)


def _selective(cmd: str) -> bool:
    """Only what the command passes counts: `delete shadows /for=C: # /shadow=x` deletes
    every copy on C: (round 7: a comment made it "one copy"). Blanking a comment can only
    take selectivity away, so `#` is read as one even where cmd would not."""
    cmd = _COMMENT.sub(lambda m: " " * len(m.group(0)), cmd)
    if _ALL.search(cmd):
        return False
    if _SELECTIVE.search(cmd):
        return True
    m = _PREDICATE.search(cmd)
    return bool(m and _ONE_COPY.search(m.group(1)) and not _WIDENS.search(m.group(1)))


_CRITICAL_SPAN_S = 3600
_MANY_SELECTIVE = 3           # this many copies deleted one by one within the hour is every copy


def recovery_hits(e) -> list:
    """[(kind, command, selective)] for each destructive recovery command the row runs,
    as the shells resolve it (_deobf) and decoded (ransomware often encodes it). Text it
    only prints (a help text) is not run (_printed)."""
    out = []
    if not _hinted(e):
        return out
    for t in _texts(e):
        for v in dict.fromkeys(x for x in (_deobf(t), _expand(t)) if x):
            for kind, rx in _RECOVERY:
                for m in rx.finditer(v):
                    if not _printed(v, m.start()):
                        span = " ".join(m.group(0).split())
                        out.append((kind, span[:160], _selective(span)))
    return list(dict.fromkeys(out))


def _phase_params() -> dict:
    ph = {}
    try:
        ph = _weighting.load().get("phases") or {}
    except Exception:                                   # noqa: BLE001 -- defaults below
        pass
    return {"min_hosts": int(ph.get("background_min_hosts", 10)),
            "share": float(ph.get("background_host_share", 0.5)),
            "min_days": int(ph.get("background_min_spread_days", 3))}


def _routine_keys(g, rows) -> set:
    """Keys (normalised commands) seen on most hosts of a big case on several days: a
    deployment tool or backup product, not one intruder. One day on most hosts is a
    push -- a deployment OR an attack -- and stays high."""
    p = _phase_params()
    n_hosts = len(g.by_type("asset"))
    if n_hosts < p["min_hosts"]:
        return set()
    hosts, days = {}, {}
    for key, e in rows:
        hosts.setdefault(key, set()).update(_assets_of(e))
        for t in [e.first_seen, e.last_seen] + [v.get("ts") for v in (e.attrs or {}).get("variants") or []
                                                if isinstance(v, dict)]:
            if t:
                days.setdefault(key, set()).add(str(t)[:10])
    return {k for k, hs in hosts.items()
            if len(hs) >= p["share"] * n_hosts and len(days.get(k, ())) >= p["min_days"]}


def _norm(s) -> str:
    return " ".join(str(s).lower().split())[:200]


def _single_rows(g) -> dict:
    """entity id -> the single rows citing it, built once per rule: scanning every
    finding per command group was quadratic (8,000 hive saves, 2026-12-15 second
    review). The rules add only derived rows, so the index stays true while they run."""
    idx: dict = {}
    for f in g.findings:
        if f.kind == "single":
            for i in dict.fromkeys(f.entity_ids or []):
                idx.setdefault(i, []).append(f)
    return idx


def _show(g, ents, *, prefix, severity, mitre, note, new_title, new_id, ts, idx=None):
    """Raise and retitle the rows that already show these records; a record with no
    row gets a new derived one. Never lowers a row."""
    idx = _single_rows(g) if idx is None else idx
    rows = list({id(f): f for e in ents for f in idx.get(e.id, ())}.values())
    for f in rows:
        sev.raise_to(f, severity)
        if not f.title.startswith(prefix):
            f.title = f"{prefix} — {f.title}"
        f.mitre = list(dict.fromkeys(list(f.mitre or []) + mitre))
        if note not in (f.summary or ""):
            f.summary = f"{f.summary} {note}".strip()
    shown = {i for f in rows for i in f.entity_ids or []}
    rest = [e for e in ents if e.id not in shown]
    if not rest:
        return
    asset = sorted({a for e in rest for a in _assets_of(e)})
    g.add_finding(Finding(
        id=new_id, title=new_title, severity=severity, confidence="medium",
        summary=note, entity_ids=[e.id for e in rest], asset_ids=asset,
        sources=sorted({s for e in rest for s in e.sources}),
        evidence=[x for e in rest[:6] for x in e.evidence[:1]], mitre=mitre,
        ts=ts, kind="derived"))


def _each_event(g, fn, errs, rule: str):
    """(event, fn(event)) for every event of the case. A row that fails is recorded and
    costs only itself: one unreadable row stopped a whole pass, and the valid rows after
    it got no content finding (2026-12-16 overnight review)."""
    from .correlate import _record_error
    for e in g.by_type("event"):
        try:
            r = fn(e)
        except Exception as x:                          # noqa: BLE001
            _record_error(errs if errs is not None else [], f"rule pass rules_detections ({rule}) failed on {e.id}", x)
            continue
        yield e, r


def _download_or_runtime(e):
    if not _hinted(e):
        return None
    r = _download_exec(e)
    if not (r and r[2]):
        u = _runtime_exec(e)
        r = (False, u, "runtime") if u else r
    return r


def _download_exec_rule(g, errs=None) -> None:
    # One row per host and command: two SIGMA rules matching one process creation are
    # one record, not two download-and-executes.
    groups: dict = {}
    for e, r in _each_event(g, _download_or_runtime, errs, "_download_exec_rule"):
        if r:
            for a in _assets_of(e) or ["?"]:
                groups.setdefault((a, _norm(r[1])), []).append((e, r[0], r[1], r[2]))
    if not groups:
        return
    routine = _routine_keys(g, [(k[1], h[0]) for k, hs in groups.items() for h in hs])
    idx = _single_rows(g)
    for (asset_id, key), hs in groups.items():
        host = _host_label(g, asset_id)
        decoded = any(h[1] for h in hs)
        code = any(h[3] is True for h in hs)
        runtime = not code and any(h[3] == "runtime" for h in hs)
        what = ("PowerShell runs code it builds at run time" if runtime else
                "PowerShell contains download-and-execute text" if not code else
                "PowerShell decodes to download-and-execute" if decoded else "PowerShell download-and-execute")
        fleet = key in routine
        shown = secret_args.hide(" ".join(hs[0][2].split()))[0][:220]
        note = ((f"The command runs code it decodes or assembles only at run time (a key, a reversal, "
                 f"characters picked from a variable), so what it runs cannot be read from the text: {shown}"
                 if runtime else
                 f"The command {'decodes to' if decoded else 'holds'} code that fetches and runs "
                 f"content: {shown}" if code else
                 f"The command {'decodes to' if decoded else 'holds'} fetch-and-run words only inside "
                 f"a comment or a quoted string, text it does not run as written: {shown}")
                + (" The same command runs on most hosts on several days: a deployment or "
                   "management tool is the likely source; confirm it is yours." if fleet else ""))
        ents = list({h[0].id: h[0] for h in hs}.values())
        first = min((e.first_seen for e in ents if e.first_seen), default=None)
        _show(g, ents, prefix=what, severity="high" if code and not fleet else "medium",
              mitre=["T1059.001"] + (["T1105"] if code else []) + (["T1027"] if decoded or runtime else []),
              note=note, new_title=f"{what} on {host}", new_id=_fid("mr1", asset_id, key), ts=first, idx=idx)


# MR-4. A service (or any command) that echoes into a named pipe: a SYSTEM service
# connecting to a pipe its creator listens on hands that creator a SYSTEM token. It is
# how "getsystem" works, and the Szechuan DC's later re-escalations (services mszhao,
# pmhrio) were only low-level "service installed" rows (2026-12-17). The pipe write is
# the evidence, not a tool name; routine (fleet-wide, every day) rows stay medium.
_PIPE_ESC = re.compile(r"(?i)(?:\bcmd(?:\.exe)?|%comspec%)[\"']?\s+/c\s+echo\s+\S+\s*>\s*\\\\\.\\pipe\\([^\s\"'|&;]+)")


def pipe_escalation_hits(e) -> list:
    """[(pipe, command)] for each command in the row that echoes into a named pipe."""
    out = []
    if not _hinted(e):
        return out
    for t in _texts(e):
        for v in dict.fromkeys(x for x in (_deobf(t), _expand(t)) if x):
            for m in _PIPE_ESC.finditer(v):
                if not _printed(v, m.start()):
                    out.append((m.group(1), " ".join(m.group(0).split())[:160]))
    return list(dict.fromkeys(out))


def _pipe_escalation_rule(g, errs=None) -> None:
    groups: dict = {}
    for e, hits in _each_event(g, pipe_escalation_hits, errs, "_pipe_escalation_rule"):
        for pipe, cmd in hits:
            for a in _assets_of(e) or ["?"]:
                groups.setdefault((a, pipe), []).append((e, cmd))
    if not groups:
        return
    routine = _routine_keys(g, [(_norm(h[1]), h[0]) for hs in groups.values() for h in hs])
    idx = _single_rows(g)
    for (asset_id, pipe), hs in groups.items():
        host = _host_label(g, asset_id)
        fleet = _norm(hs[0][1]) in routine
        note = (f"A command on {host} writes into the named pipe {pipe}: {secret_args.hide(hs[0][1])[0]}. "
                "Run as a service, it gives whoever listens on that pipe a SYSTEM token "
                "(privilege escalation by named-pipe impersonation)."
                + (" The same command runs on most hosts on several days: confirm it is yours."
                   if fleet else ""))
        ents = list({h[0].id: h[0] for h in hs}.values())
        first = min((x.first_seen for x in ents if x.first_seen), default=None)
        _show(g, ents, prefix="Privilege escalation", severity="medium" if fleet else "high",
              mitre=["T1134.001", "T1543.003"], note=note,
              new_title=f"Privilege escalation: a command writes into the pipe {pipe} on {host}",
              new_id=_fid("mr4", asset_id, pipe), ts=first, idx=idx)


# MR-5. One account opening the admin share (ADMIN$ / C$) of three or more hosts within ten
# minutes: share spraying, or a tool being pushed. APT3's spray over IT001, ACCT001 and the
# DC was only low-level "NetShare Access" rows (2026-12-17). Management software does this
# too: the same account on most hosts on several days is routine and stays medium.
_ADMIN_SHARE = re.compile(r"(?i)sharename:\s*\\\\\*\\(admin\$|c\$)")
_SRC_USER = re.compile(r"(?i)(?:^|¦)\s*srcuser:\s*([^¦]+?)\s*(?:¦|$)")
_SPRAY_HOSTS, _SPRAY_SECONDS = 3, 600


def _user_admin_share(e) -> bool:
    """A row opening an admin share as a user (not a machine account): MR-5 reads these."""
    d = str((e.attrs or {}).get("details") or "")
    u = _SRC_USER.search(d) if _ADMIN_SHARE.search(d) else None
    return bool(u) and not u.group(1).strip().endswith("$")


def _admin_share_rule(g, errs=None) -> None:
    rows = []
    for e in g.by_type("event"):
        try:
            d = str((e.attrs or {}).get("details") or "")
            if not d or not _ADMIN_SHARE.search(d):
                continue
            u = _SRC_USER.search(d)
            t = keys.to_utc_dt(e.first_seen)
            if not u or t is None or u.group(1).strip().endswith("$"):
                continue                                  # machine accounts sync shares all day
            for a in _assets_of(e):
                rows.append((u.group(1).strip().lower(), t, a, e))
        except Exception as x:                            # noqa: BLE001
            if errs is not None:
                errs.append(("_admin_share_rule", x))
    if not rows:
        return
    rows.sort(key=lambda r: (r[0], r[1]))
    routine = _routine_keys(g, [(r[0], r[3]) for r in rows])
    idx, i = _single_rows(g), 0
    while i < len(rows):
        j = i
        while j + 1 < len(rows) and rows[j + 1][0] == rows[i][0] and \
                (rows[j + 1][1] - rows[i][1]).total_seconds() <= _SPRAY_SECONDS:
            j += 1
        win = rows[i:j + 1]
        hosts = {r[2] for r in win}
        if len(hosts) >= _SPRAY_HOSTS:
            acct, fleet = rows[i][0], rows[i][0] in routine
            names = ", ".join(sorted(_host_label(g, h) for h in hosts))
            span = int((win[-1][1] - win[0][1]).total_seconds() // 60)
            note = (f"The account {acct} opened the admin share of {len(hosts)} hosts within "
                    f"{span or 1} minute(s): {names}. That is how a password is sprayed or a tool "
                    "is pushed before remote execution."
                    + (" The same account does this on most hosts on several days: a management "
                       "tool is the likely source; confirm it is yours." if fleet else ""))
            ents = list({r[3].id: r[3] for r in win}.values())
            _show(g, ents, prefix="Admin share access", severity="medium" if fleet else "high",
                  mitre=["T1021.002", "T1110.003"], note=note,
                  new_title=f"Admin share access: {acct} on {len(hosts)} hosts within {span or 1} min",
                  new_id=_fid("mr5", acct, str(win[0][1])), ts=win[0][3].first_seen, idx=idx)
            i = j + 1
        else:
            i += 1


# MR-6. Directory replication by a USER account (event 4662 with replication rights; the
# rule names "DcSync" / "replication from non-machine account"): the domain's secrets copied
# out -- a domain compromise, however the source host ran it. It sat at medium on the DCSync
# hold-out because no command line said "dcsync" (#71). Counterweight: an account that
# replicates on 3+ different days is a sync service; it is left as it was.
_DCSYNC_TITLE = re.compile(r"(?i)replication from non[- ]?(?:machine|dc)|\bdc ?sync\b")
_EV_USER = re.compile(r"(?i)(?:^|¦)\s*(?:user|subjectusername|srcuser):\s*([^¦]+?)\s*(?:¦|$)")


def _dcsync_event_rule(g, errs=None) -> None:
    # From the EVENTS, like the other rules here: the rows' findings are built after this pass,
    # so reading g.findings saw nothing (round-3 final test).
    groups: dict = {}
    for e in g.by_type("event"):
        try:
            a = e.attrs or {}
            if not _DCSYNC_TITLE.search(str(a.get("title") or e.label or "")):
                continue
            m = _EV_USER.search(str(a.get("details") or ""))
            u = m.group(1).strip().lower() if m else ""
            if not u or u.endswith("$"):
                continue
            for asset in _assets_of(e) or ["?"]:
                groups.setdefault((asset, u), []).append(e)
        except Exception as x:                               # noqa: BLE001
            if errs is not None:
                errs.append(("_dcsync_event_rule", x))
    if not groups:
        return
    days: dict = {}
    for (_a, u), es in groups.items():
        for e in es:
            t = keys.to_utc_dt(e.first_seen) if e.first_seen else None
            if t:
                days.setdefault(u, set()).add(t.date())
    idx = _single_rows(g)
    for (asset, u), es in groups.items():
        if len(days.get(u, ())) >= 3:
            continue                                          # a sync account's routine
        host = _host_label(g, asset)
        first = min((e.first_seen for e in es if e.first_seen), default=None)
        note = (f"Directory replication by the user account {u} on {host}: the domain's password "
                "hashes were copied out (DCSync). This is a domain-level compromise: the domain's "
                "own key material is in the attacker's hands.")
        _show(g, es, prefix="Directory replication (DCSync)", severity="critical", mitre=["T1003.006"],
              note=note, new_title=f"Directory replication (DCSync) by {u} on {host}",
              new_id=_fid("mr6", asset, u), ts=first, idx=idx)


# Direction from the command itself (#70): a command on host A that names host B as its
# target (\\\\B\\share, /node:B, -ComputerName B, psexec \\\\B) is movement FROM A TO B. The
# reports guessed direction from "one account on two hosts" and reversed a WMI attack.
_TARGET_RX = re.compile(r"(?i)(?:\\\\([A-Za-z0-9][\w.-]{1,62})\b|/node:\"?([A-Za-z0-9][\w.-]{1,62})"
                        r"|-computername\s+\"?([A-Za-z0-9][\w.-]{1,62}))")


def _direction_rule(g, errs=None) -> None:
    names = {}
    for a in g.by_type("asset"):
        if a.label:
            names[a.label.lower()] = a
            names[a.label.split(".")[0].lower()] = a
    if len({x.id for x in names.values()}) < 2:
        return
    for f in g.findings:
        try:
            src = set(f.asset_ids or [])
            if len(src) != 1 or "Direction:" in (f.summary or ""):
                continue
            texts = [f.summary or ""]
            for eid in (f.entity_ids or [])[:20]:
                e = g.entities.get(eid)
                if e is not None and e.type == "event":
                    texts += [t for t in _texts(e) if t]
            tgts = []
            for t in texts:
                for m in _TARGET_RX.finditer(t):
                    n = next(x for x in m.groups() if x).lower()
                    a = names.get(n) or names.get(n.split(".")[0])
                    if a is not None and a.id not in src and a.label not in tgts:
                        tgts.append(a.label)
            if tgts:
                f.summary = (f"{f.summary or ''} Direction: from {_host_label(g, next(iter(src)))} to "
                             f"{', '.join(tgts[:4])} (the command names the target).").strip()
        except Exception as x:                               # noqa: BLE001
            if errs is not None:
                errs.append(("_direction_rule", x))


def _recovery_rule(g, errs=None) -> None:
    per_host: dict = {}
    for e, hits in _each_event(g, recovery_hits, errs, "_recovery_rule"):
        for kind, cmd, selective in hits:
            for a in _assets_of(e) or ["?"]:
                per_host.setdefault(a, []).append((e, kind, cmd, selective))
    if not per_host:
        return
    routine = _routine_keys(g, [(_norm(c), e) for hs in per_host.values() for e, _, c, _ in hs])
    idx = _single_rows(g)
    for asset_id, hs in per_host.items():
        host = _host_label(g, asset_id)
        # One row per hour-long cluster of such commands on the host.
        hs.sort(key=lambda h: str(h[0].first_seen or ""))
        clusters, last = [], None
        for h in hs:
            t = keys.to_utc_dt(h[0].first_seen)
            if not clusters or t is None or last is None or (t - last).total_seconds() > _CRITICAL_SPAN_S:
                clusters.append([])
            clusters[-1].append(h)
            last = t or last
        for cl in clusters:
            many = len({_norm(h[2]) for h in cl if h[3]}) >= _MANY_SELECTIVE
            strong = [h for h in cl if (many or not h[3]) and _norm(h[2]) not in routine]
            # Critical takes two different destructive acts from two different records;
            # one command line naming both is one signal. History lines carry the file's
            # time, not the command's, so they never pair on time.
            timed = [h for h in strong if "psreadline" not in _weighting._artifact_of(h[0]).lower()]
            two = _two_acts(timed)
            severity = "critical" if two else "high" if strong else "medium"
            kinds = list(dict.fromkeys(h[1] for h in cl))
            cmds = list(dict.fromkeys(secret_args.hide(h[2])[0] for h in cl))
            note = (f"Recovery-inhibiting command(s) on {host}: " + "; ".join(cmds[:4])
                    + ("…" if len(cmds) > 4 else "") + "."
                    + (" Two different destructive acts within an hour: a step taken before "
                       "files are encrypted or destroyed." if two else "")
                    + ("" if strong else " Only selective deletion (one copy) or a command that "
                       "runs on most hosts on several days: likely backup housekeeping."))
            ents = list({h[0].id: h[0] for h in cl}.values())
            _show(g, ents, prefix="Recovery-inhibiting command", severity=severity, mitre=["T1490"],
                  note=note, new_title=f"Recovery-inhibiting command: {', '.join(kinds)} on {host}",
                  new_id=_fid("mr2", asset_id, str(cl[0][0].first_seen)), ts=cl[0][0].first_seen, idx=idx)


def _record(e) -> set:
    """What names the Windows record under a row: its Windows ids, else its record key,
    else the row. Two rules (two entities) on one process creation are one record; they
    counted as two acts and made critical (2026-12-15 review)."""
    a = e.attrs or {}
    return set(a.get("win_ids") or []) or {a.get("record_key") or e.id}


def _two_acts(hits) -> bool:
    """Two different destructive acts on two different records within _CRITICAL_SPAN_S.
    One pass in time order with a window per kind: the pairwise scan was quadratic over
    thousands of same-kind deletions that can never pair (2026-12-15 review). Each window
    also counts its hits by record and by command, so "is any hit here a different record
    and command" is arithmetic, not a scan: hits that kept failing to pair (one record)
    were still scanned every time (second review). A hit naming several records cannot
    be counted that way; a window holding one falls back to the scan."""
    timed = sorted(((t, h) for h in hits for t in [keys.to_utc_dt(h[0].first_seen)] if t),
                   key=lambda x: x[0])
    win: dict = {}                     # kind -> [deque of (time, hit, recs, cmd), Counter, multi]
    for t, b in timed:
        rb, cb = _record(b[0]), _norm(b[2])
        for kind, (q, cnt, multi) in win.items():
            while q and (t - q[0][0]).total_seconds() > _CRITICAL_SPAN_S:
                _, _, ra, ca = q.popleft()
                cnt.subtract([("r", r) for r in ra] + [("c", ca)] + [("rc", r, ca) for r in ra])
                multi[0] -= len(ra) > 1
            if kind == b[1] or not q:
                continue
            if multi[0]:
                if any(not (ra & rb) and ca != cb for _, _, ra, ca in q):
                    return True
            elif len(q) > sum(cnt[("r", r)] for r in rb) + cnt[("c", cb)] - sum(cnt[("rc", r, cb)] for r in rb):
                return True            # more hits than those sharing b's record or command
        w = win.setdefault(b[1], [collections.deque(), collections.Counter(), [0]])
        w[0].append((t, b, rb, cb))
        w[1].update([("r", r) for r in rb] + [("c", cb)] + [("rc", r, cb) for r in rb])
        w[2][0] += len(rb) > 1
    return False


# MR-3. Credential dumping, by what the command does; a rule NAME is not evidence (a
# DetectRaptor-only whoami -> comsvcs MiniDump -> reg save SAM -> PsExec chain was five
# medium rows, 2026-12-15 review). Counterweight: the same command on most hosts on
# several days (a backup or management product) is medium, as for MR-1.
# A scan to the end of the statement from EVERY start word was quadratic: 32 KB of
# `procdump -ma -e 1 ...` or `ntdsutil x ...` took 2-6 s per reader (round 10). ntdsutil's
# scan stops at the next start word (which then tries the same rest). procdump's first
# start reads its whole statement once and says in `hit` whether it found a PID or lsass
# after its first -ma (any later -ma has less after it); a statement without one is no hit.
_PD = r"\bprocdump\w*(?:\.exe)?[\"']?\s"
_CRED_DUMP = (
    # comsvcs' MiniDump export by name (MiniDumpW too) or ordinal 24, also written #+24,
    # #0024 or #-4294967272 (it wraps); a renamed copy is any DLL called with ,MiniDump.
    # `\s*(?:,\s*)?`, not `\s*,?\s*`: two runs of spaces split a long run every way (round 10).
    ("process memory dumped through comsvcs.dll MiniDump", "T1003.001",
     re.compile(r"(?i)(?:\bcomsvcs(?:\.dll)?[\"']?\s*(?:,\s*)?(?:minidumpw?\b|#(?:\+?0*24|-0*4294967272)\b)"
                r"|\brundll32(?:\.exe)?[\"']?\s+[\"']?[^\s,\"']+\.dll[\"']?\s*,\s*minidumpw?\b)[^|&;\r\n]*")),
    # -ma / -mp (full, mini-plus) of lsass by name under any program name (a renamed copy
    # keeps procdump's switches), or of a PID under procdump's own name. A number that is
    # another switch's value (-e 1, -n 3, -s 5, -c 80, -m 500) is not a PID: a crash or
    # hang capture of a named web worker read as a process dump (round 9).
    ("LSASS memory dumped with procdump", "T1003.001",
     re.compile(rf"(?i)(?:{_PD}(?:(?>[^|&;\r\n]*?[-/]m[ap]\b)[^|&;\r\n]*?(?P<hit>\blsass"
                r"|(?<!\S)(?<![-/][ensmcrp]\s)(?<![-/](?:cl|ml|pl|tc)\s)\d+(?!\S)))?"
                r"|(?P<ma>(?<!\S)[-/]m[ap]\b(?:(?!(?<!\S)[-/]m[ap]\b)[^|&;\r\n])*?\blsass))[^|&;\r\n]*")),
    # The WHOLE hive: `reg save HKLM\SYSTEM\CurrentControlSet\Services\X` is one
    # program's settings, not the boot key (2026-12-15 second review).
    ("registry hive holding credentials saved", "T1003.002",
     re.compile(r"(?i)\breg(?:\.exe)?[\"']?\s+(?:save|export)\s+[\"']?(?:hklm|hkey_local_machine)"
                r"\\(?:sam|security|system)\\?[\"']?(?=\s|$)[^|&;\r\n]*")),
    # ntdsutil takes any unique prefix: "i" is ifm, "cr fu" is create full (ifm only).
    ("AD database copied with ntdsutil", "T1003.003",
     re.compile(r"(?i)\bntdsutil(?:\.exe)?[\"']?\s(?:(?!\bntdsutil(?:\.exe)?[\"']?\s)[^|&;\r\n])*?(?:\bifm\b|\bcr\w*\s+(?:sysvol\s+)?fu\w*)[^|&;\r\n]*")),
    # (Kept LAST: tests read the entries above by position.)
    # The credential modules' own command syntax: reading logon secrets from LSASS, and
    # the SAM / LSA secrets / a DC's replicated hashes. The rule NAME "Mimikatz Execution"
    # is lowered (a name is not evidence); the command that RAN is the evidence, and it
    # sat at medium on 12 hosts of the 108-host lab (2026-12-17). Printed or quoted text
    # does not count (_printed).
    ("credentials read from LSASS memory (sekurlsa module)", "T1003.001",
     re.compile(r"(?i)\bsekurlsa::(?:logonpasswords|wdigest|msv|kerberos|ekeys|tspkg|credman|minidump)\b[^|&;\r\n]*")),
    ("domain or local credential store read (lsadump module)", "T1003",
     re.compile(r"(?i)\blsadump::(?:dcsync|sam|secrets|lsa|cache|trust)\b[^|&;\r\n]*")),
    # A Kerberos ticket forged from a stolen domain key: the domain is the attacker's.
    ("Kerberos ticket forged (golden or silver ticket)", "T1558.001",
     re.compile(r"(?i)\bkerberos::(?:golden|silver)\b[^|&;\r\n]*")),
)
_DUMP_PID = re.compile(r"(?i)(?:minidumpw?|#[+-]?\d+|[-/]m[ap])\b[^|&;\r\n]*?"
                       r"(?<![^\s\"',])(?<![-/][ensmcrp]\s)(?<![-/](?:cl|ml|pl|tc)\s)(\d+)(?![^\s\"',])")


def _printed(text: str, at: int) -> bool:
    """The command at `at` is only text: inside a comment or a quoted/printed string, or
    an argument of echo/Write-Output (`echo "reg save HKLM\\SAM ..."` was high). Not when
    the printed text is piped on or saved (`echo ... | cmd`, `> x.bat`, round 7), or
    written to a file a later command runs (round 9). The mask is built once per text:
    once per match made a 10 KB line cost 14 s (round 9)."""
    seg = text[max(text.rfind(c, 0, at) for c in "|&;\r\n") + 1:at]
    if _literal_mask(text)[at:at + 3] != text[at:at + 3]:
        return True
    words = list(re.finditer(rf"(?i)(?:^|[\s(]){_PRINT_WORD}\b", seg))
    if not words:
        return False
    # `Write-Output (reg save ...)` / `$(...)` run it and print the output; a print word in
    # a loop's list or a closed block (`for %i in (echo) do ...`, `{ echo ok } reg ...`)
    # is not what takes the command as its argument (round 7).
    rest, depth = seg[words[-1].end():], 0
    for c in rest:
        depth += (c in "({") - (c in ")}")
        if depth < 0:
            return False
    return not depth and not re.search(r"(?i)\b(?:do|then|else)\b", rest) and not _consumed(text, at)


def _dump_found(m) -> bool:
    """A procdump statement read once (round 10) is a hit only when it holds a PID or lsass."""
    return "hit" not in m.re.groupindex or m.group("hit") is not None or m.group("ma") is not None


def cred_dump_hits(e) -> list:
    """[(what, technique, command)] for each credential-dumping command in the row that
    is run as code (not printed, quoted or commented out), as the shells resolve it and
    decoded."""
    out = []
    if not _hinted(e):
        return out
    for t in _texts(e):
        for v in dict.fromkeys(x for x in (_deobf(t), _expand(t)) if x):
            out += [(what, tid, " ".join(m.group(0).split())[:160])
                    for what, tid, rx in _CRED_DUMP for m in rx.finditer(v)
                    if _dump_found(m) and not _printed(v, m.start())]
    return list(dict.fromkeys(out))


def _lsass_pids(g) -> set:
    """(asset, pid) of every process the case shows to be lsass (rules_process.keep_for_rules
    puts the PIDs on the host)."""
    return {(a.id, str(p)) for a in g.by_type("asset") for p in (a.attrs or {}).get("lsass_pids") or []}


_FUNC_DEF = re.compile(r"(?im)\bfunction\s+[\w-]+\s*(?:\(|\{)")


def _defines_functions(e) -> bool:
    """The row's text is a script that DEFINES functions (a module's source, e.g. a whole
    credential toolkit loaded by a 4104 block): a command named in it is present, not run.
    The Invoke-Mimikatz source names lsadump::dcsync and kerberos::golden in its help, and
    both read as a domain compromise three minutes before the real one (2026-12-17, #51/#61)."""
    return any(len(_FUNC_DEF.findall(t or "")) >= 3 for t in _texts(e))


def _render_roles(g) -> dict:
    from . import render
    try:
        return render.host_roles(g)
    except Exception:                                        # noqa: BLE001
        return {}


def _cred_dump_rule(g, errs=None) -> None:
    groups: dict = {}
    for e, hits in _each_event(g, cred_dump_hits, errs, "_cred_dump_rule"):
        for what, tid, cmd in hits:
            for a in _assets_of(e) or ["?"]:
                groups.setdefault((a, what, _norm(cmd)), []).append((e, tid, cmd))
    if not groups:
        return
    routine = _routine_keys(g, [(k[2], h[0]) for k, hs in groups.items() for h in hs])
    idx, lsass = _single_rows(g), None
    roles = _render_roles(g)
    # When was the domain key first taken (the krbtgt secret read, or a DCSync that ran)? A
    # "forged ticket" earlier than that is a script that only CONTAINS the command: the
    # Invoke-Mimikatz source matched at 08:01, three minutes before the krbtgt dump (#51).
    _key_theft = sorted(str(h[0].first_seen) for (a, w, k), hs2 in groups.items() for h in hs2
                        if h[0].first_seen and "forged" not in w and ("dcsync" in k or "krbtgt" in k)
                        and not _defines_functions(h[0]))
    first_key = _key_theft[0] if _key_theft else None
    for (asset_id, what, key), hs in groups.items():
        host = _host_label(g, asset_id)
        fleet = key in routine
        weak = False
        if "comsvcs" in what or ("procdump" in what and "lsass" not in key):
            # MiniDump (or procdump of a PID) dumps whatever PID it is given: LSASS only when
            # the command names it or that PID is lsass on this host. An arbitrary PID read as LSASS.
            lsass = _lsass_pids(g) if lsass is None else lsass
            pid = _DUMP_PID.search(key)
            weak = "lsass" not in key and not (pid and (asset_id, pid.group(1)) in lsass)
            what = (what.replace("LSASS", "process") if weak else
                    "LSASS memory dumped through comsvcs.dll MiniDump" if "comsvcs" in what else what)
        prefix = "Process memory dump" if weak else "Credential dumping"
        note = (f"{prefix} on {host}, {what}: {secret_args.hide(hs[0][2])[0]}."
                + (" Nothing collected shows the dumped process is LSASS; dumping LSASS this way is "
                   "how credentials are stolen, so check which process it was." if weak else "")
                + (" The same command runs on most hosts on several days: a backup or management "
                   "product is the likely source; confirm it is yours." if fleet else ""))
        ents = list({h[0].id: h[0] for h in hs}.values())
        first = min((e.first_seen for e in ents if e.first_seen), default=None)
        # DOMAIN COMPROMISE IS CRITICAL. A ticket forged from the domain key, or credentials
        # dumped on a host whose own events show it is a domain controller: APT29's krbtgt
        # dump and golden ticket read "high" next to a phishing macro (2026-12-17 review).
        # Counterweight: the command itself (not a rule name), not fleet routine, and the
        # DC role from that host's evidence, never its name.
        forged = "forged" in what
        forged_ok = forged and first_key is not None and str(first or "") >= first_key
        # Only in a script's source (functions defined around it): present, not run.
        source_only = all(_defines_functions(h[0]) for h in hs)
        # #61: a DCSync that ran replicates the domain's secrets from ANY host.
        domain = (not (fleet or weak or source_only)
                  and (forged_ok or "dcsync" in key or (not forged and asset_id in roles)))
        if source_only:
            note += (" The command appears inside a script that defines functions (a tool's source "
                     "loaded into memory): it is present, which is serious, but this row does not "
                     "show it ran.")
        if forged and not forged_ok:
            note += (" No theft of the domain key appears before it in this evidence: the forging "
                     "command may only be present in a script, not run. Check whether a ticket was used.")
        if domain:
            note += (" This is a domain-level compromise: the domain's own key material or a "
                     "domain controller's credentials are in the attacker's hands.")
        _show(g, ents, prefix=prefix, severity="critical" if domain else ("medium" if fleet or weak else "high"),
              mitre=sorted({h[1] for h in hs}), note=note, new_title=f"{prefix}: {what} on {host}",
              new_id=_fid("mr3", asset_id, what, key), ts=first, idx=idx)


# A superset of what MR-1..MR-3 can match: their words, a blob _expand decodes, or an
# obfuscation _deobf resolves (the plain words may only appear once it has). Plain
# substrings first, then a few patterns each behind a substring it needs: one regex of
# every alternative cost 5 s per pass over a 69-host case's 54 MB of row text (round 7).
# The obfuscation half is _deobf's own triggers, each in the form _deobf accepts: cmd's
# %v:..% AND !v:..! (delayed expansion), a variable `set` on the line, -f items with an
# alignment or format ({0,1}, {0:x}), a '+' of quoted or parenthesised pieces
# (('ie')+('x')), [string]::Join. Each of those hid an attack _deobf reads (round 9).
_HINT_WORDS = ("vssadmin", "shadowcopy", "wbadmin", "bcdedit", "comsvcs", "procdump", "ntdsutil", "minidump",
               "lsass", "frombase64string", "-bxor", "invoke-expression", "[char", "-join", "::join", "mdr",
               "scriptblock]::create", "invokescript", "securestring", "ptrtostring", "::reverse",
               "downloadstring", "downloaddata", "downloadfile", "net.webclient", "invoke-webrequest",
               "invoke-restmethod", "reflection.assembly]::load", "start-bitstransfer", "httpclient",
               "webrequest]::create", "curl", "wget", "sekurlsa::", "lsadump::", "kerberos::", "\\.\\pipe\\",
               "\\*\\admin$", "\\*\\c$")
_HINT_RX = tuple((n, re.compile(rx)) for n, rx in (
    ("iex", r"\biex\b"), ("iwr", r"\biwr\s"), ("irm", r"\birm\s"),
    ("reg", r"\breg(?:\.exe)?['\s]+(?:save|export)"),
    ("%", r"%[a-z_][\w()]*:"), ("!", r"![a-z_][\w()]*:"), ("set", r"\bset\s+\w+="), ("{", r"\{\d{1,6}[,:}]"),
    ("$", r"\$(?:env:[\w()]+|shellid|pshome|verbosepreference)\s*(?:\.tostring\(\))?\[|\$[\w:]+\S*\[\s*-?\d+\s*(?:,|\.\.)"),
    ("|", r"\|\s*(?:powershell|pwsh)")))
_HINT_JOIN = re.compile(r"['\")\]]\s*\+\s*[('\"]")
_HINT_ENC = re.compile(_ENC_ARG.pattern.removeprefix("(?i)"))
_HINT_DASHES = ("-e", "/e", "\u2013", "\u2014", "\u2015")


def _hint(low: str) -> bool:
    """Looked for with carets, backticks and double quotes dropped (v^ss"adm"in, I`E`X, a
    blob split by a caret); a '+' join of quoted pieces on the text as written."""
    flat = low.replace("^", "").replace("`", "").replace('"', "")     # str.translate: 3 s on 54 MB
    return (any(w in flat for w in _HINT_WORDS) or any(n in flat and rx.search(flat) for n, rx in _HINT_RX)
            or ("+" in low and bool(_HINT_JOIN.search(low)))
            or (any(d in flat for d in _HINT_DASHES) and bool(_HINT_ENC.search(flat))))


def _hinted(e) -> bool:
    """A cheap look for what one of the rules needs before the full reading: every row of
    a big Evtx collection comes through here."""
    a = e.attrs or {}
    raw = " ".join(str(v) for v in [a.get(k) for k in ("ev_cmdline", "command", "cmdline", "details")]
                   + [x.get("text") for x in a.get("variants") or [] if isinstance(x, dict)] if v)
    return bool(raw) and _hint(raw.lower())


def keep_for_rules(ents) -> None:
    """Mapper time: a row its source rated below the floor still reaches these rules when
    its command does what they look for. An "IN DEVELOPMENT" Evtx rule scores 0, so an
    encoded download-and-execute under it was dropped at ingest and never decoded
    (2026-12-15 review). Text only in a comment or a printed string is not kept; code
    built at run time is (it cannot be read, so it is never dropped, round 7)."""
    for e in ents:
        if e.type != "event" or (e.anomaly or 0) >= 10:
            continue
        try:
            if not _hinted(e):
                continue
            dx = download_exec(e)
            keep = (dx and dx[2]) or recovery_hits(e) or cred_dump_hits(e) or runtime_exec(e) \
                or pipe_escalation_hits(e) or _user_admin_share(e)
        except Exception as x:                          # noqa: BLE001
            # one row only, and kept: a row these rules cannot read is unreadable, never
            # proven harmless (as code built at run time is)
            from .schema import map_skip
            map_skip("content rules (one row)", x)
            keep = True
        if keep:
            e.anomaly = 10
            e.severity = sev.max_level(e.severity, sev.from_anomaly(10))


def derive(g, *, errs=None, **_ctx) -> None:
    """Every rule here, each on its own: one failing never takes the others down, and is
    recorded in `errs` (the case's partial-analysis list)."""
    from .correlate import _record_error
    errs = [] if errs is None else errs
    for rule in (_download_exec_rule, _recovery_rule, _cred_dump_rule, _pipe_escalation_rule,
                 _admin_share_rule, _dcsync_event_rule, _direction_rule):
        try:
            rule(g, errs)
        except Exception as e:                          # noqa: BLE001
            _record_error(errs, f"rule pass rules_detections ({rule.__name__}) failed", e)
