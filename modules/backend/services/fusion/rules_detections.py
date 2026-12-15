"""Content rules over detection rows the case already fused (rules audit, batch 5).

A rule NAME is not evidence: "T1059.001-..." in a DetectRaptor rule name made rows
high on its own, and the fix lowers those to medium. What keeps a real attack high
is what the command itself says. These passes read the command text a row already
carries (Hayabusa `ev_cmdline`/`details`, PSReadline `command`, fold variants):

  MR-1  PowerShell that runs downloaded code, plain or behind base64/-EncodedCommand.
  MR-2  Commands that destroy the means of recovery (shadow copies, backup catalogue,
        boot recovery).

A row that already shows the record is raised and retitled in place (one record,
one row). A record no row shows yet gets a new `derived` row, so a burst can still
count it as a member (_coordinated_activity skips derived rows when it decides what
is "already shown").
"""
from __future__ import annotations

import base64
import binascii
import re
import zlib

from . import keys
from . import secret_args
from . import severity as sev
from . import weighting as _weighting
from .correlate import _assets_of, _fid, _host_label
from .mappers import details as DET
from .schema import Finding

_MAX_DECODED = 64 * 1024      # one blob's decoded text; a bigger one is cut, never inflated further
_MAX_DEPTH = 3                # encoded command inside an encoded command (seen on a real test run)
_MAX_BLOBS = 20

# PowerShell takes any prefix of -EncodedCommand (-e, -en, -enc ...) or -ec, with - or /
# or a Unicode dash; the flag word is checked in _expand (llm_sim._decode_ps does the
# same for the model's copy, -EncodedCommand only).
_ENC_ARG = re.compile(r"(?i)(?<![\w-])[-/\u2013\u2014\u2015](e\w*)\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})")
_FROM_B64 = re.compile(r"(?i)frombase64string\(\s*[\"']([A-Za-z0-9+/\s]{16,}={0,2})[\"']")

# Execute + fetch, close together. Two words anywhere in a 50 KB script block are
# not a cradle (a module can mention both a thousand lines apart).
_EXEC = re.compile(r"(?i)\biex\b|invoke-expression|\.invoke\(")
_FETCH = re.compile(r"(?i)downloadstring|downloaddata|downloadfile|net\.webclient|invoke-webrequest"
                    r"|invoke-restmethod|\b(?:iwr|irm)\s|reflection\.assembly\]::load|start-bitstransfer")
_NEAR = 300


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
    out += [v.get("text") for v in a.get("variants") or [] if isinstance(v, dict)]
    return list(dict.fromkeys(str(t) for t in out if t))


def _b64(blob: str, context: str) -> str:
    """Decoded text of one blob, '' when it is not base64. -EncodedCommand is always
    UTF-16LE; FromBase64String may hold UTF-16, UTF-8 or gzip/deflate bytes."""
    s = re.sub(r"\s+", "", blob)
    s = s[:len(s) // 4 * 4]               # a truncated row: decode what is whole
    try:
        raw = base64.b64decode(s)
    except (binascii.Error, ValueError):
        return ""
    if raw[:2] == b"\x1f\x8b" or "deflatestream" in context.lower():
        try:
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS if raw[:2] == b"\x1f\x8b" else -15
                                     ).decompress(raw, _MAX_DECODED)   # capped: no zip bomb
        except zlib.error:
            pass
    raw = raw[:_MAX_DECODED]
    if len(raw) > 3 and raw[1::2].count(0) >= len(raw) // 4:
        return raw.decode("utf-16le", "replace")
    return raw.decode("utf-8", "replace")


def _expand(text: str) -> str:
    """`text` with every base64 blob replaced by what it decodes to, nested blobs
    included (depth/count capped). '' when nothing decoded. In place, so an `iex`
    outside a blob stays next to the download inside it."""
    out, seen = text, set()
    for _ in range(_MAX_DEPTH):
        changed = False
        for rx in (_ENC_ARG, _FROM_B64):
            for m in list(rx.finditer(out)):
                blob = m.group(m.lastindex)
                if rx is _ENC_ARG and not (m.group(1).lower() == "ec"
                                           or "encodedcommand".startswith(m.group(1).lower())):
                    continue                    # -Encoding, -ErrorAction ...: not a blob
                if blob in seen or len(seen) >= _MAX_BLOBS:
                    continue
                seen.add(blob)
                d = _b64(blob, out)
                head = d[:400]
                if d and sum(c.isprintable() or c.isspace() for c in head) >= 0.9 * len(head):
                    out = out.replace(blob, "\n" + d + "\n", 1)
                    changed = True
        if not changed:
            break
    return out if out != text else ""


def _cradle(text: str):
    """The fetch-and-execute span of `text`, or None."""
    fetch = [m.start() for m in _FETCH.finditer(text)]
    if not fetch:
        return None
    for m in _EXEC.finditer(text):
        near = [p for p in fetch if abs(p - m.start()) <= _NEAR]
        if near:
            lo, hi = min(near + [m.start()]), max(near + [m.end()])
            return text[lo:hi + 120]
    return None


def download_exec(e):
    """(decoded: bool, snippet) when the row's command fetches and executes code."""
    for t in _texts(e):
        snip = _cradle(t)
        if snip:
            return False, snip
        x = _expand(t)
        snip = _cradle(x) if x else None
        if snip:
            return True, snip
    return None


# MR-2. Each pattern is the destructive form only: `vssadmin create/list shadows`,
# `resize ... /maxsize=10%|UNBOUNDED|20GB` and `wbadmin start backup` never match.
_RECOVERY = (
    ("shadow copies deleted", re.compile(r"(?i)\bvssadmin(?:\.exe)?[\"']?\s+delete\s+shadows\b[^|&;\r\n]*")),
    ("shadow copies deleted", re.compile(r"(?i)\bwmic(?:\.exe)?[\"']?\s+(?:/\S+\s+)*shadowcopy\b[^|&;\r\n]*\bdelete\b[^|&;\r\n]*")),
    ("shadow copies deleted", re.compile(r"(?i)win32_shadowcopy\b[^\r\n]{0,120}?(?:\.delete\(\)|remove-ciminstance|remove-wmiobject)")),
    ("shadow storage shrunk", re.compile(r"(?i)\bvssadmin(?:\.exe)?[\"']?\s+resize\s+shadowstorage\b[^|&;\r\n]*?/maxsize=\s*\d{1,3}\s*(?:mb|kb)\b")),
    ("backup catalogue deleted", re.compile(r"(?i)\bwbadmin(?:\.exe)?[\"']?\s+delete\s+(?:catalog|systemstatebackup)\b[^|&;\r\n]*")),
    ("boot recovery disabled", re.compile(r"(?i)\bbcdedit(?:\.exe)?[\"']?[^|&;\r\n]*?(?:recoveryenabled\s+(?:no|off|0)\b|bootstatuspolicy\s+ignoreallfailures)")),
)
# Deleting ONE copy (the oldest, or a named id) is what backup software does to make room.
_SELECTIVE = re.compile(r"(?i)/oldest\b|/shadow\s*=|\bwhere\b|-filter\b")
_CRITICAL_SPAN_S = 3600


def recovery_hits(e) -> list:
    """[(kind, command, selective)] for each destructive recovery command in the row."""
    out = []
    for t in [x for t in _texts(e) for x in (t, _expand(t)) if x]:   # ransomware often encodes it
        for kind, rx in _RECOVERY:
            for m in rx.finditer(t):
                cmd = " ".join(m.group(0).split())[:160]
                out.append((kind, cmd, bool(_SELECTIVE.search(cmd))))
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


def _show(g, ents, *, prefix, severity, mitre, note, new_title, new_id, ts):
    """Raise and retitle the rows that already show these records; a record with no
    row gets a new derived one. Never lowers a row."""
    ids = {e.id for e in ents}
    rows = [f for f in g.findings if f.kind == "single" and ids & set(f.entity_ids or [])]
    for f in rows:
        if sev.at_least(severity, f.severity):
            f.severity = severity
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
        summary=note, entity_ids=[e.id for e in rest[:25]], asset_ids=asset,
        sources=sorted({s for e in rest for s in e.sources}),
        evidence=[x for e in rest[:6] for x in e.evidence[:1]], mitre=mitre,
        ts=ts, kind="derived"))


def _download_exec_rule(g) -> None:
    # One row per host and command: two SIGMA rules matching one process creation are
    # one record, not two download-and-executes.
    groups: dict = {}
    for e in g.by_type("event"):
        r = download_exec(e)
        if r:
            for a in _assets_of(e) or ["?"]:
                groups.setdefault((a, _norm(r[1])), []).append((e, r[0], r[1]))
    if not groups:
        return
    routine = _routine_keys(g, [(k[1], h[0]) for k, hs in groups.items() for h in hs])
    for (asset_id, key), hs in groups.items():
        host = _host_label(g, asset_id)
        decoded = any(h[1] for h in hs)
        what = "PowerShell decodes to download-and-execute" if decoded else "PowerShell download-and-execute"
        fleet = key in routine
        shown = secret_args.hide(" ".join(hs[0][2].split()))[0][:220]
        note = (f"The command {'decodes to' if decoded else 'holds'} code that fetches and runs "
                f"content: {shown}"
                + (" The same command runs on most hosts on several days: a deployment or "
                   "management tool is the likely source; confirm it is yours." if fleet else ""))
        ents = list({h[0].id: h[0] for h in hs}.values())
        first = min((e.first_seen for e in ents if e.first_seen), default=None)
        _show(g, ents, prefix=what, severity="medium" if fleet else "high",
              mitre=["T1059.001", "T1105"] + (["T1027"] if decoded else []),
              note=note, new_title=f"{what} on {host}", new_id=_fid("mr1", asset_id, key), ts=first)


def _recovery_rule(g) -> None:
    per_host: dict = {}
    for e in g.by_type("event"):
        for kind, cmd, selective in recovery_hits(e):
            for a in _assets_of(e) or ["?"]:
                per_host.setdefault(a, []).append((e, kind, cmd, selective))
    if not per_host:
        return
    routine = _routine_keys(g, [(_norm(c), e) for hs in per_host.values() for e, _, c, _ in hs])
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
            strong = [h for h in cl if not h[3] and _norm(h[2]) not in routine]
            # Critical takes two different destructive acts from two different records;
            # one command line naming both is one signal. History lines carry the file's
            # time, not the command's, so they never pair on time.
            timed = [h for h in strong if "psreadline" not in _weighting._artifact_of(h[0]).lower()]
            def _gap(a, b):
                ta, tb = keys.to_utc_dt(a[0].first_seen), keys.to_utc_dt(b[0].first_seen)
                return abs((ta - tb).total_seconds()) if ta and tb else None
            two = any(a[1] != b[1] and a[0].id != b[0].id and _norm(a[2]) != _norm(b[2])
                      and (_gap(a, b) is not None and _gap(a, b) <= _CRITICAL_SPAN_S)
                      for a in timed for b in timed)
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
                  new_id=_fid("mr2", asset_id, str(cl[0][0].first_seen)), ts=cl[0][0].first_seen)


def derive(g, **_ctx) -> None:
    """Every rule here, each on its own: one failing never takes the others down."""
    for rule in (_download_exec_rule, _recovery_rule):
        try:
            rule(g)
        except Exception:                               # noqa: BLE001
            import traceback
            traceback.print_exc()
