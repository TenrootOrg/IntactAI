"""Files dropped into the Case Analysis chat: several in one message, each one
put where the case already keeps that kind of thing, with no form to fill.

  velociraptor  an offline collection / Full hunt zip -> case_files.add with a
                data_type, which recognises it and imports it like
                Velociraptor -> Offline collection -> Import;
  log           a SIEM / firewall / EDR / IdP / proxy export, or any other file that
                file_readers opens (an event log, an archive, a capture, a document)
                -> case_files.add with its data_type, parsed into a case run
                (external_logs.start);
  notes         an e-mail or the customer's own account -> case_files.add with
                data_type "notes": the same incident notes store._reported()
                hands the model as reported, not evidence;
  file          pictures, and what no reader opens -> case_files.add as plain
                evidence, linked to a host / Timeline row it names.

Nothing here writes a file or a run itself: every limit case_files.add enforces
(100 MB, empty file, names, a Closed case refusing log runs, a Timeline row that
must exist) still decides. One file failing is that file's result only.
"""
from __future__ import annotations

import io
import json
import os
import re

from . import case_files, external_logs, file_types
from .file_readers import is_secret

HEAD = 64 * 1024
MAX_FILES = 20                 # one chat message; more is a bulk import, not a chat turn

_LOG_EXT = (".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".log", ".cef", ".leef", ".syslog")
_NOTE_EXT = (".eml", ".txt", ".md", "")
# Zip entry names only a Velociraptor collector / hunt download writes. Local file
# headers carry the entry name, so the first 64 KB usually show one of them.
_COLLECTOR = (b"collection_context.json", b"uploads/auto/", b"uploads/ntfs/", b"hunt_info.json",
              b"client_info.json", b"data.zip", b"results/")
_MAIL_HDR = re.compile(r"^(from|to|cc|subject|date|received|message-id|mime-version|reply-to|sent):",
                       re.I | re.M)
_TS_LEAD = re.compile(r"^\s*[\[<]?(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\d{1,2}/\d{1,2}/\d{2,4}[ ,T]+\d{1,2}:\d{2}"
                      r"|[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}|<\d{1,3}>|\d{10}(?:\.\d+)?\b)")
_LOGGY = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b\w+=\S|\b(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRIT|NOTICE)\b")
_FID = re.compile(r"\bf_[0-9a-f]{12}\b")

# Field names (lowercased, letters and digits only) that say what a log is.
# First match wins, in this order: an IdP sign-in also has an IP, an EDR event a host.
_TYPE_KEYS = (
    ("idp", {"userprincipalname", "conditionalaccessstatus", "authenticationrequirement", "appdisplayname",
             "signinactivity", "authenticationdetails", "eventtype+actor", "outcome+actor",
             "logintype", "authenticationmethod", "mfadetail", "displaymessage+actor"}),
    ("edr", {"commandline", "processcommandline", "parentimage", "parentprocessname", "initiatingprocessfilename",
             "initiatingprocesscommandline", "sha256hashdata", "eventsimplename", "processname+sha256",
             "image+parentimage", "filehash", "processpath", "actiontype+devicename", "threatname",
             "detectname", "parentcommandline"}),
    ("proxy", {"url", "csuri", "cshost", "csuristem", "requesturl", "qname", "queryname", "dnsquery",
               "useragent+status", "httpstatus", "scstatus", "urlcategory"}),
    ("firewall", {"srcip+dstip", "sourceip+destinationip", "src+dst", "srcaddr+dstaddr", "sourceaddress+destinationaddress",
                  "dstport", "destinationport", "policyid", "srcintf", "dstintf", "proto+action"}),
    ("siem", {"raw", "sourcetype", "timegenerated", "eventdataset", "index+time", "ruleName", "alertname",
              "offensename", "eventid+channel"}),
)


def _norm(k) -> str:
    return re.sub(r"[^a-z0-9]", "", str(k).lower())


def _type_of(fields) -> str:
    """A log's data_type from its field names, else "auto" (the parser guesses it
    from the rows it read: external_logs.guess_type, better than a blind "other")."""
    have = {_norm(f) for f in fields}
    for dt, keys in _TYPE_KEYS:
        if any(all(_norm(p) in have for p in k.split("+")) for k in keys):
            return dt
    return "auto"


def _json_fields(text) -> list | None:
    """Keys (nested ones flattened, "a.b" -> "a", "b", "ab") of the first JSON record,
    or None when the text is not JSON / JSON lines."""
    s = text.lstrip()
    if s[:1] not in ("{", "["):
        return None
    obj = None
    try:
        obj = json.loads(s)
    except ValueError:
        try:
            obj = json.loads(s.splitlines()[0])
        except (ValueError, IndexError):
            # a JSON array cut at 64 KB: its first object still parses
            m = re.match(r"\[\s*(\{.*?\})\s*,\s*\{", s, re.S)
            try:
                obj = json.loads(m.group(1)) if m else None
            except ValueError:
                obj = None
    while isinstance(obj, list) and obj:
        obj = obj[0]
    if isinstance(obj, dict):
        for k in ("result", "results", "value", "records", "events", "hits", "data"):   # API envelopes
            v = obj.get(k)
            if isinstance(v, list) and v and isinstance(v[0], dict):
                obj = v[0]
                break
            if isinstance(v, dict) and k == "result":     # Splunk's export: one {"result": {...}} per line
                obj = v
                break
    if not isinstance(obj, dict):
        return [] if obj is not None else None
    out = []

    def walk(o, pre=""):
        for k, v in o.items():
            out.extend([k, pre + k])
            if isinstance(v, dict) and len(out) < 2000:
                walk(v, pre + k)
    walk(obj)
    return out


def _header_fields(text) -> list:
    first = next((ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")), "")
    if first.startswith("#Fields:"):                                     # W3C / IIS / proxy logs
        return first[8:].split()
    for sep in ("\t", ",", ";", "|"):
        cols = [c.strip().strip('"') for c in first.split(sep)]
        if len(cols) >= 3 and all(c and len(c) <= 60 for c in cols):
            return cols
    return []


def _text(head) -> str | None:
    """The head as text, or None when it is binary."""
    enc = external_logs.encoding_of(head)
    if enc.startswith("utf-16"):
        return head.decode(enc, "replace")
    if b"\x00" in head[:4096]:
        # A few NULs in a text (a log cut by a crash, a field padded by the device) are no program.
        clean = head[:4096].replace(b"\x00", b"")
        if len(clean) < 0.95 * len(head[:4096]) or re.search(rb"[\x01-\x08\x0e-\x1a\x1c-\x1f]", clean):
            return None
        try:
            clean[:-4].decode("utf-8")
        except UnicodeDecodeError:
            return None
        head = head.replace(b"\x00", b" ")
    return head.decode(enc, "replace")


def classify(file_name, head_bytes) -> tuple:
    """(kind, data_type) of a file from its name and first bytes: kind is
    velociraptor | log | notes | file; data_type is the case_files.add value for
    the first three (an external_logs.DATA_TYPES key, or "auto"), "" for file."""
    n, h = str(file_name or "").lower(), bytes(head_bytes or b"")
    if h[:4] == b"PK\x03\x04":
        if b"[Content_Types].xml" in h or re.search(rb"(word|xl|ppt)/", h[:2048]):
            return "file", ""                                            # an office document
        if any(m in h for m in _COLLECTOR):
            return "velociraptor", "auto"
        return "file", ""
    if h[:2] == b"\x1f\x8b":
        # A list of double extensions missed ".ndjson.gz", every Elastic export.
        return ("log", "auto") if n.endswith(tuple(x + ".gz" for x in _LOG_EXT)) else ("file", "")
    t = _text(h)
    if t is None or h[:5] == b"%PDF-" or h[:4] == b"\xd0\xcf\x11\xe0" \
            or n.endswith(case_files._IMAGE + (".pdf", ".docx", ".xlsx", ".pptx", ".msg", ".evtx", ".zip")):
        return "file", ""
    if n.endswith(".eml") or len(_MAIL_HDR.findall(t[:4000])) >= 2:
        return "notes", external_logs.NOTES
    jf = _json_fields(t)
    if jf is not None:
        return "log", _type_of(jf)
    if re.search(r"\b(CEF|LEEF):\d", t[:4000]):
        return "log", "firewall" if re.search(r"\b(src|dst|dpt|spt)=", t[:4000]) else "siem"
    lines = [ln for ln in t.splitlines()[:40] if ln.strip()]
    hdr = _header_fields(t)
    if hdr and (n.endswith((".csv", ".tsv")) or _type_of(hdr) != "auto"):
        return "log", _type_of(hdr)
    if lines:
        stamped = [ln for ln in lines if _TS_LEAD.match(ln)]
        kv = [ln for ln in lines if len(re.findall(r"\b[\w.-]+=\S", ln)) >= 3]
        if len(kv) >= 0.6 * len(lines):                                  # key=value (FortiGate, Palo Alto...)
            return "log", _type_of(re.findall(r"\b([\w.-]+)=", " ".join(kv[:5])))
        # A chat export also starts its lines with a time: a log's lines also carry
        # addresses, key=value pairs or a level word.
        if len(stamped) >= 0.6 * len(lines) and sum(1 for ln in stamped if _LOGGY.search(ln)) >= 0.3 * len(stamped):
            return "log", "auto"
    if n.endswith(_LOG_EXT):
        return "log", "auto"
    if n.endswith(_NOTE_EXT) or "." not in os.path.basename(n):
        return "notes", external_logs.NOTES
    return "file", ""


class _Chain:
    """Bytes already read, then the rest of the stream: a page too big to be answers.
    seek(0) only rewinds what was already read -- it is only ever asked before the
    first read (_rewound)."""
    def __init__(self, data, stream):
        self._buf, self._s = io.BytesIO(data), stream

    def seek(self, pos):
        if pos != 0:
            raise OSError("only seek(0)")
        self._buf.seek(0)

    def read(self, n=-1):
        b = self._buf.read(n)
        if n is None or n < 0:
            return b + (self._s.read() or b"")
        return b if len(b) == n else b + (self._s.read(n - len(b)) or b"")


class _Rest:
    """A stream that cannot seek back: the head already read, then the rest."""

    def __init__(self, head, stream):
        self.head, self.stream = head, stream

    def read(self, n=-1):
        if n is None or n < 0:                             # read() means everything left
            out, self.head = self.head + self.stream.read(), b""
            return out
        if self.head:
            out, self.head = self.head[:n], self.head[n:]
            return out
        return self.stream.read(n)


def _rewound(head, stream):
    try:
        stream.seek(0)
        return stream, True
    except (AttributeError, OSError, ValueError):
        return _Rest(head, stream), False


def _size_tail(body, path=None) -> tuple:
    """(size, last bytes) of the file: some types are known only by their end."""
    from .file_readers import ends
    if path:
        return os.path.getsize(path), ends(path)[1]
    size = body.seek(0, 2)
    body.seek(max(size - (1 << 18), 0))
    tail = body.read()
    body.seek(0)
    return size, tail


_WRITTEN = re.compile(r"\.(txt|text|md|eml|html?)$", re.I)


class _Case:
    """Hosts and Timeline rows of the case, read once and only when a file needs them."""

    def __init__(self, case_id):
        self.case_id, self._g = case_id, None

    def graph(self):
        if self._g is None:
            try:
                self._g = case_files._store().load_graph(self.case_id)
            except Exception:                              # noqa: BLE001 -- no graph: nothing to link
                self._g = False
        return self._g

    def links(self, text) -> dict:
        g = self.graph()
        if not g or not text:
            return {}
        low = text.lower()
        ids = {i for f in g.findings for i in f.ids()}
        fid = next((m for m in _FID.findall(low) if m in ids), "")
        if fid:
            return {"finding_id": fid}                     # case_files.add takes its host and time
        hosts = sorted({e.label for e in g.entities.values() if e.type == "asset" and len(e.label or "") >= 3
                        and re.search(r"(?<![a-z0-9])" + re.escape(e.label.lower()) + r"(?![a-z0-9])", low)})
        return {"host": ", ".join(hosts)[:200]} if hosts else {}


_WHAT = {"velociraptor": "Velociraptor offline collection", "notes": "incident notes (the customer's account)",
         "file": "evidence file"}


# An answered questionnaire (it_questions.py) is small and keeps its answers in a JSON
# block near its END, past the head classify() reads: read a small page whole to see it.
_ANSWERS_MAX = 5 * 1024 * 1024
_ANSWERS_MARK = b'id="intact-answers"'


def _answers(case_id, name, data) -> dict:
    """Import the organisation's answered questionnaire: Timeline verdicts, host status,
    people's cards, notes, the page kept as a case file (store.it_questions_import)."""
    from . import store
    try:
        res = store.it_questions_import(case_id, data.decode("utf-8", "replace"), apply=True)
    except ValueError as e:                             # another case's page, or not one we sent
        return {"name": name, "kind": "answers", "status": "failed", "detail": str(e)}
    return {"name": name, "kind": "answers", "status": "imported",
            "detail": (f"the organisation's answers: {res.get('answered', 0)} answered, "
                       f"{res.get('rows', 0)} Timeline row(s) updated, {len(res.get('applied') or [])} change(s) "
                       f"applied, {len(res.get('cards') or [])} card(s) waiting for you")}


def _one(case_id, name, stream, ctx, user, note, src_path=None) -> dict:
    head = stream.read(HEAD) or b""
    if str(name or "").lower().endswith((".html", ".htm")):
        data = head + (stream.read(_ANSWERS_MAX + 1 - len(head)) or b"")
        if len(data) <= _ANSWERS_MAX and _ANSWERS_MARK in data:
            return _answers(case_id, name, data)
        # Not answers: on as any other file, from its FIRST byte (everything read so far
        # goes back in front of the rest).
        stream = io.BytesIO(data) if len(data) <= _ANSWERS_MAX else _Chain(data, stream)
    body, seekable = _rewound(head, stream)
    kind, data_type = classify(name, head)
    if kind in ("file", "velociraptor") and head[:4] == b"PK\x03\x04" and seekable:
        # The collector writes collection_context.json last, often past the head:
        # the central directory says for sure (the same tests case_files.add and
        # the log reader make). A hunt Summary is read as rows; any other zip is a file.
        if case_files.is_velociraptor_collection(body):
            kind, data_type = "velociraptor", "auto"
        else:
            body.seek(0)
            kind, data_type = ("log", "auto") if external_logs.hunt_results(body) is not None else ("file", "")
        body.seek(0)
    # Whatever is left goes to the reader for its type, like a file added on the External data tab.
    reader = why = ""
    if kind in ("file", "notes") and not case_files.picture_mime(name):
        size, tail = _size_tail(body, src_path) if seekable or src_path else (None, b"")
        known = file_types.identify(name, len(head) if size is None else size, head, tail)
        # Notes are what a person wrote, and a model reads them: a private key, a script or a
        # settings file is none.
        written = known["type"] == "e-mail" or known["type"] in ("text", "log", "empty file") and _WRITTEN.search(str(name)) \
            and not is_secret(_text(head) or "")
        if known["kind"] == "log" and not (kind == "notes" and written):
            kind, data_type, reader = "log", "auto", known["type"]
        elif kind == "file":
            why = known.get("why") or ""
    label = (f"file ({reader})" if reader else
             f"log export ({external_logs.DATA_TYPES[data_type]})" if data_type in external_logs.DATA_TYPES
             else "log export") if kind == "log" else _WHAT[kind]
    by = f" by {user}" if user and user != "system" else ""
    desc = f"{label[:1].upper()}{label[1:]}, dropped into the case chat{by}" \
           + (f" (type {'detected from its fields' if data_type not in ('auto', '') else 'read from its rows'})"
              if kind == "log" and not reader else "") + (f". Message: {note.strip()}" if note and note.strip() else "")
    picture = kind == "file" and case_files.picture_mime(name)
    title = os.path.splitext(os.path.basename(str(name)))[0] or "file"
    if picture and note.strip():
        title = " ".join(note.strip().splitlines()[0].split())[:100]
        desc = f"Submitted{by}: {note.strip()}"
    link = ctx.links(f"{note if picture else ''}\n{name}\n{(_text(head) or '')[:20000]}") if kind == "file" or reader else {}
    res = case_files.add(case_id, body, name, name=title,
                         description=desc[:1000], source="other", source_other="Case chat",
                         data_type=data_type, src_path=src_path, **link)
    out = {"name": name, "kind": kind}
    if kind != "file":
        out["data_type"] = data_type
    if res.get("error"):
        return {**out, "status": "failed", "detail": res["error"]}
    if res.get("data_type") == case_files.VELOCIRAPTOR:   # add's own check decides, whatever we guessed
        out.update(kind="velociraptor", data_type=case_files.VELOCIRAPTOR)
    elif out["kind"] == "velociraptor":                   # markers in the head, but not a collection
        out.update(kind="log", data_type=data_type)
    out.update(status="imported" if out["kind"] == "velociraptor" else "added", file_id=res["id"])
    if res.get("run_id"):
        out["run_id"] = res["run_id"]
    out["detail"] = {
        "velociraptor": f"importing into Velociraptor, then fused into the case (run {res.get('run_id')})",
        "log": f"parsing as {reader or external_logs.DATA_TYPES.get(data_type, 'log data (type from its rows)')}; "
               f"its rows join the analysis when the run ends (run {res.get('run_id')})",
        "notes": "read as the customer's account: reported facts for the chat and report, not evidence",
        "file": "kept as evidence" + (f", linked to {res.get('finding_title') or res.get('host')}"
                                      if res.get("finding_id") or res.get("host") else "")
                + (f"; NOT analysed: {why}" if why else ""),
    }[out["kind"]]
    return out


def intake(case_id, files, *, user="system", note="") -> dict:
    """Route every file of one chat message; see the module docstring. `files`:
    (file_name, binary stream) pairs, or Flask FileStorage objects."""
    ctx, results = _Case(case_id), []
    for i, f in enumerate(files or []):
        # (name, stream) or, for a file over 100 MB sent in chunks first, (name, stream, the
        # finished upload's path): moved into the case rather than copied
        name, stream = (f.filename, f.stream) if hasattr(f, "filename") else f[:2]
        src = None if hasattr(f, "filename") or len(f) < 3 else f[2]
        name = str(name or "file")
        if i >= MAX_FILES:
            results.append({"name": name, "kind": "file", "status": "failed",
                            "detail": f"at most {MAX_FILES} files per message -- send the rest in another one"})
            continue
        try:
            results.append(_one(case_id, name, stream, ctx, user, note, src_path=src))
        except Exception as e:                             # noqa: BLE001 -- one file never fails the others
            results.append({"name": name, "kind": "file", "status": "failed", "detail": f"could not add it: {e}"})
    _match_replies(case_id, results, user)
    return {"files": results, "summary": _summary(results)}


def _match_replies(case_id, results, user) -> None:
    """An e-mail or notes dropped in the chat may be the organisation's reply: matched to the
    open round's questions in the background (questionnaire.match_answers), as cards in Review."""
    from . import case_files, questionnaire
    for r in results:
        if r.get("kind") != "notes" or r.get("status") == "failed" or not r.get("file_id"):
            continue
        try:
            path = case_files.path_of(case_id, r["file_id"])
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(40000)
        except Exception:                                # noqa: BLE001 -- kept as notes either way
            continue
        import threading
        threading.Thread(target=questionnaire.match_answers, args=(case_id, text), kwargs={"user": user},
                         daemon=True, name="match-reply").start()
        r["detail"] += "; matched to the open questions in the background (answers become cards in Review)"


def _summary(results) -> str:
    ok = [r for r in results if r["status"] != "failed"]
    bad = [r for r in results if r["status"] == "failed"]
    if not results:
        return "No files were attached."
    parts = [f"**{len(ok)} of {len(results)} file(s) added to the case.**" if bad
             else f"**{len(ok)} file(s) added to the case.**"]
    parts += [f"`{r['name']}`: {r['detail']}." for r in ok]
    kinds = {r["kind"] for r in ok}
    if kinds & {"velociraptor", "log"}:
        parts.append("New data is fused into the analysis once its run finishes; findings and the report "
                     "update after the next Refusion.")
    if "notes" in kinds:
        parts.append("The notes are what the customer says happened: the chat checks them against the evidence "
                     "rather than taking them as proof.")
    if bad:
        parts.append("Not added: " + "; ".join(f"`{r['name']}` ({r['detail']})" for r in bad) + ".")
    return " ".join(parts)
