"""Per-row anomaly scoring. Reuses the memory module's ``_row_severity``
when importable; otherwise a self-contained fallback with the same weights
(so the fusion layer + its tests run with no memory-module dependency).
"""

from __future__ import annotations

_CRIT = ("page_execute_readwrite", "execute_writecopy", "execute_readwrite", "rwx")
_HIGH = ("powershell", "certutil", "rundll32", "regsvr32", "mshta", "wmic",
         "bitsadmin", "wscript", "cscript", "schtasks", "psexec", "mimikatz",
         "cobalt", "metasploit", "meterpreter", "rubeus", "sharphound",
         "\\temp\\", "\\appdata\\", "\\programdata\\", "\\public\\",
         "unsigned", "hidden", "inject", "hollow", "orphan", ".tmp")
_MED = ("established", "listening", "syn_sent")

try:  # prefer the real scorer for parity with memory analysis
    from services.memory.analyzers import _row_severity as _real  # type: ignore
except Exception:  # pragma: no cover - exercised when memory module absent
    _real = None


def score_row(row) -> int:
    if _real is not None:
        try:
            return int(_real(row))
        except Exception:
            pass
    if not isinstance(row, dict):
        return 0
    blob = " ".join(str(v) for v in row.values()).lower()
    s = 0
    for kw in _CRIT:
        if kw in blob:
            s += 100
    for kw in _HIGH:
        if kw in blob:
            s += 10
    for kw in _MED:
        if kw in blob:
            s += 1
    return s


# ---- a process row's own score (FIX P10) -------------------------------------------
# score_row summed keywords over the whole row: the image's own name ("powershell",
# "schtasks") and any "\temp\" or "\programdata\" in its ARGUMENTS each added 10, so two
# self-matches made Windows Search's indexer, an agent's PowerShell script and a policy
# agent's schtasks "Suspicious process" at high. What a process DOES is in its
# arguments' verbs; WHERE it runs from is its own folder; its name is only context.
import re as _re

_STRONG_ARG = _re.compile(
    r"(?i)frombase64string|downloadstring|downloadfile|downloaddata|\biex\b|invoke-expression"
    r"|net\.webclient|invoke-webrequest|invoke-restmethod|start-bitstransfer")
# An encoded command alone is how management agents pass scripts (6 on a real 69-host
# case); what it decodes to is judged like plain text.
_ENC_ARG = _re.compile(r"(?i)(?<![\w-])[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc\w*|ec)\s+[a-z0-9+/=]{8,}")
_WEAK_ARG = _re.compile(r"(?i)(?<![\w-])[-/](?:ep|exec\w*)\s+bypass\b|-w(?:indowstyle)?\s+h(?:idden)?\b")
_URL = _re.compile(r"(?i)\bhttps?://")
_WRITABLE_DIR = _re.compile(r"(?i)\\(?:users|appdata|temp|perflogs)\\|\\programdata\\(?!microsoft\\)")
# Programs that fetch a URL given on their command line. rundll32 is not here: Windows'
# WebDAV client runs as `rundll32 davclnt.dll,DavSetCookie <host> http://<host>/` (378
# processes on a real case).
_URL_FETCHERS = frozenset({"certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "msiexec.exe"})
_LOLBIN_NAMES = frozenset({"powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe",
                           "certutil.exe", "bitsadmin.exe", "wscript.exe", "cscript.exe", "wmic.exe",
                           "schtasks.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe"})


def _image_and_args(exe, cmdline):
    """(image path, the arguments only): the command line minus its own image."""
    c = str(cmdline or "").strip()
    if c.startswith('"'):
        img, _, args = c[1:].partition('"')
    else:
        img, _, args = c.partition(" ")
    return (str(exe or "").strip().strip('"') or img), args


def process_score(name, exe=None, cmdline=None) -> int:
    """A running process's anomaly from its own row: >= 20 (a "Suspicious process" row)
    needs code fetched or run from text (plain or encoded), a URL handed to a fetching
    program, or an encoded command with a hidden window or policy bypass; the
    unsigned-and-odd +40 is added by the caller."""
    img, args = _image_and_args(exe, cmdline)
    base = _re.split(r"[\\/]", str(name or img or "").strip().strip('"'))[-1].lower()
    s = 0
    enc = bool(_ENC_ARG.search(args))
    if enc:
        from .rules_detections import _expand      # decodes -EncodedCommand (lazy: no import cycle)
        args = f"{args} {_expand(args) or ''}"
        s += 10
    if _STRONG_ARG.search(args) or (base in _URL_FETCHERS and _URL.search(args)):
        s += 20
    if _WEAK_ARG.search(args):
        s += 5
    folder = img.replace("/", "\\").rsplit("\\", 1)[0] + "\\" if "\\" in img or "/" in img else ""
    if folder and _WRITABLE_DIR.search(folder):
        s += 10
    if base in _LOLBIN_NAMES:
        s += 5
    return s
