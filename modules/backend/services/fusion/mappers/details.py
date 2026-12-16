"""Parser for the Hayabusa/SIGMA ``Details`` field — a ` ¦ `-delimited key:value
string carrying the process/account/network/hash context of each detection.

Pure (imports nothing from fusion), so it's reusable and cycle-free like keys.py.
NEVER raises — malformed input yields an empty/partial dict (the fuzz suite feeds junk).

Real shapes (from committed fixtures):
  EID 1 (Sysmon process create):
    Cmdline: "..." ¦ Proc: C:\\Windows\\System32\\cmd.exe ¦ User: NT AUTHORITY\\SYSTEM ¦
    ParentCmdline: ... ¦ PID: 5064 ¦ ParentPID: 1472 ¦ Hashes: MD5=..,SHA256=..,IMPHASH=..
  EID 3 (Sysmon netconn):
    Initiated: true ¦ Proto: tcp ¦ SrcIP: .. ¦ TgtIP: 20.42.65.89 ¦ TgtPort: 443 ¦
    User: HOST\\user ¦ Proc: ...OneDrive.exe ¦ PID: 4684
  Defender variant: Time: ".." ¦ User: SYSTEM   (no Proc/PID — handled by None returns)
"""

from __future__ import annotations

_DELIM = " ¦ "


def parse_details(s) -> dict:
    """Split a Details string into a lowercased key->value dict. Splits on ` ¦ ` then the
    FIRST `: ` (values contain ':' — paths, URLs, times). A key named again never replaces
    the first value: " ¦ " is not escaped, so `<payload> # ¦ Cmdline: <a routine>` made the
    routine the row's command (round 9). Every later copy is kept as `key#2`, `key#3`...,
    and such a row is not whole (cut_by_delimiter): which copy is the logged one is unknown."""
    out: dict = {}
    if not isinstance(s, str) or not s:
        return out
    copies: dict = {}
    for tok in s.split(_DELIM):
        if ": " in tok:
            k, v = tok.split(": ", 1)
        elif ":" in tok:
            k, v = tok.split(":", 1)
        else:
            continue
        k = k.strip().lower()
        if k:
            copies[k] = n = copies.get(k, 0) + 1
            out[k if n == 1 else f"{k}#{n}"] = v.strip()
    return out


# What a source writes after a script field, in its order (Hayabusa's ScriptBlock/Payload/
# HostApplication stand alone; agentic._EVTX_KEYS writes Path, ContextInfo, Payload, TgtFile,
# TgtObj, ParentProc, Data in this order, and no event logs a script beside a parent image).
_AFTER_SCRIPT = {"scriptblock": ("path", "contextinfo", "payload", "tgtfile", "tgtobj", "data"),
                 "contextinfo": ("payload", "tgtfile", "tgtobj", "data"),
                 "payload": ("tgtfile", "tgtobj", "data"),
                 "data": (), "hostapplication": (), "message": ()}


def cut_by_delimiter(raw) -> bool:
    """Whether a Details may end a field where the attacker's text says: " ¦ " is not escaped,
    so `<benign> ¦ Zzz: & <payload>` parses as the benign part (2026-12-16). Any Details
    naming a field twice (a script block's too, round 9); a Cmdline not followed at once by
    Proc; a script field followed by a field its source never writes after it (round 11:
    `ScriptBlock: <benign> ¦ ParentImage: <payload>` hid the payload as a parent's text).
    Read it on the WHOLE text: the mapper cuts Details for display (weighting.own_text)."""
    raw = str(raw or "")
    if _DELIM not in raw:
        return False
    keys = [t.split(":", 1)[0].strip().lower() for t in raw.split(_DELIM)]
    if len(keys) != len(set(keys)):
        return True
    for i, k in enumerate(keys[:-1]):
        if k == "cmdline" and keys[i + 1] != "proc":
            return True
        if k in _AFTER_SCRIPT:
            order = iter(_AFTER_SCRIPT[k])
            if not all(x in order for x in keys[i + 1:]):    # in the source's order, or cut
                return True
    return False


def _intish(v):
    try:
        return str(int(str(v).strip()))
    except (TypeError, ValueError):
        return None


def pid(d: dict):
    return _intish(d.get("pid"))


def parentpid(d: dict):
    return _intish(d.get("parentpid") or d.get("ppid"))


def proc(d: dict):
    return d.get("proc") or None


def cmdline(d: dict):
    return d.get("cmdline") or None


def user(d: dict):
    """Returns (domain, user) split on the first backslash, or (None, user)."""
    raw = d.get("user")
    if not raw or raw in ("-", "N/A"):
        return None, None
    if "\\" in raw:
        dom, usr = raw.split("\\", 1)
        return dom.strip() or None, usr.strip() or None
    return None, raw.strip() or None


def tgtip(d: dict):
    return d.get("tgtip") or None


def srcip(d: dict):
    return d.get("srcip") or None


def hashes(d: dict) -> dict:
    """Parse `MD5=..,SHA256=..,IMPHASH=..` into {md5, sha256, imphash} (lowercased)."""
    raw = d.get("hashes")
    out: dict = {}
    if not isinstance(raw, str):
        return out
    for part in raw.split(","):
        if "=" in part:
            a, b = part.split("=", 1)
            a, b = a.strip().lower(), b.strip().lower()
            if a and b:
                out[a] = b
    return out
