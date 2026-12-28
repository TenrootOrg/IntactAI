"""An export of Amazon CloudWatch Logs holds other logs: each row has a time and, in one column, the line that the
machine or the service wrote. `lines` gives those lines, so each is read as the log it is (a network flow, sshd, an
AWS trail) and not as a sentence. Until 2026-12-28 the result of a Logs Insights query gave no rows at all, and the
sign-in failures of filter-log-events were not counted."""
import csv
import io
import json
import re
from datetime import datetime, timezone

# (What the head of such an export holds: a file without it is not parsed twice.)
_HEAD = re.compile(r'"(?:logEvents|ingestionTime|@message)"|"field"\s*:\s*"@|^\W*@?timestamp\W+@?message\b|'
                   r'^\d{4}-\d\d-\d\dT[\d:.]{12}Z (?:\{|\d+ (?:\d{12}|unknown|-) (?:eni-|- ))', re.I)
_OWN = {"timestamp", "message", "ingestiontime", "logstreamname", "loggroupname", "eventid", "id", "ptr", "log", "logstream", "loggroup"}
_S3 = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]{12}Z (?=\{|\d+ (?:\d{12}|unknown|-) (?:eni-|- ))", re.M)
_FLOW = re.compile(r"\d+ (?:\d{12}|unknown|-) (?:eni-|- )")
_TIMED = re.compile(r'"[^"]*(?:time|date|\bts)[^"]*"\s*:', re.I)


def _records(text):
    try:
        got = [json.loads(text)]
    except ValueError:                                     # one JSON object on each line
        got = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    for o in got:
        if isinstance(o, dict) and len(got) == 1 or isinstance(o, dict) and "logEvents" in o:
            o = next((o[k] for k in ("events", "logEvents", "results") if isinstance(o.get(k), list)), [o])
        for r in o if isinstance(o, list) else [o]:
            if isinstance(r, list):                        # Logs Insights: [{"field": "@message", "value": "..."}, ...]
                r = {c["field"]: c.get("value") for c in r}
            yield r


def _line(r) -> str:
    r = {k.lower().lstrip("@"): v for k, v in r.items()}
    if not {"timestamp", "message"} <= r.keys() or r.keys() - _OWN or not isinstance(r["message"], str):
        raise ValueError("another file")
    said, at = " ".join(r["message"].split("\n")).strip(), str(r["timestamp"] or "").strip()
    if at.isdigit():
        at = datetime.fromtimestamp(int(at) / 1000, timezone.utc).isoformat(timespec="milliseconds")[:23] + "Z"
    at = at.replace(" ", "T")
    if said.startswith("{"):
        return said if _TIMED.search(said) else '{"@timestamp": "%s", %s' % (at, said[1:]) if said[1:].strip() != "}" else ""
    return said if _FLOW.match(said) else f"{at} {said}"


_AUDIT = re.compile(r"^-{2,3}([0-9A-Za-z]{8})-{1,3}([A-Z])--[ \t]*\r?$", re.M)


def _modsecurity(text) -> str:
    """The audit log of ModSecurity in its own form: each request is a block of parts (--1a2b3c4d-A--: time and client,
    B: the request, F: the answer, H: the messages). One JSON line for each request, as its JSON form names them."""
    one, out = {}, []
    parts = _AUDIT.split(text)
    for part, said in zip(parts[2::3], parts[3::3]):
        said = said.strip("\r\n")
        if part == "A":
            m = re.match(r"\[([^\]]+?)(?:\.\d+)?( [+-]\d{4})?\] (\S+) (\S+) (\d+) (\S+) (\d+)", said)
            one = {"transaction.time": m[1] + (m[2] or ""), "transaction.transaction_id": m[3], "transaction.remote_address": m[4],
                   "transaction.local_address": m[6]} if m else {}
        elif part == "B":
            one["request.request_line"] = said.split("\n", 1)[0].strip()
            for k in ("Host", "User-Agent"):
                m = re.search(rf"^{k}: (.+?)\r?$", said, re.M | re.I)
                if m:
                    one[f"request.headers.{k}"] = m[1]
        elif part == "F":
            m = re.match(r"HTTP/\S+ (\d{3})", said)
            one["response.status"] = m and m[1]
        elif part == "H":
            one["audit_data.messages"] = " ".join(ln for ln in said.splitlines() if "[id " in ln)
        elif part == "Z" and one.get("transaction.time"):
            out.append(json.dumps(one))
            one = {}
    return "\n".join(out)


def lines(text) -> str:
    """The lines inside the export; any other text as it is."""
    if isinstance(text, str) and _AUDIT.search(text[:3000]):
        return _modsecurity(text) or text
    if not isinstance(text, str) or not _HEAD.search(text[:3000].lstrip("\ufeff \r\n")):
        return text
    if _S3.match(text):                                    # exported to a bucket: the time, then the line
        return _S3.sub("", text)
    try:
        rows = _records(text) if text.lstrip("\ufeff \r\n")[:1] in "[{" else csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
        return "\n".join(filter(None, map(_line, rows))) or text
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, csv.Error):
        return text
