"""Raw collected data for the case chat: read narrowly, on demand, never in bulk.

A collection returns far more than Case Analysis maps (mappers.SUPPORTED_ARTIFACTS):
the rest stays in Velociraptor and never reaches the graph, and detections alone are
sometimes not enough. Here the investigating model reads that data itself -- ONE
artifact source, a host or a few, a time range, a value -- and gets at most
RAW_LIMIT_MAX rows of capped cells. Nothing is copied into the case or the graph.

  READ_TOOLS   {name: (fn(case_id, args) -> dict, description)}: raw_sources,
               raw_query, timesketch_query. Never raise: a failure is {"error": ...}.
  ACTIONS / SIGNATURES   collect_artifact, in actions.py's prepare/apply/revert shape:
               run one existing Velociraptor artifact with parameters on case hosts.

Injection: client/flow/hunt ids and artifact names pass vql_safety's shape validators
and are quoted with escape_vql_string; every free-form value (text, IP, a where value,
a time) travels as a VQL env variable, never inside the query text; a column name must
be one the source itself returned. Elasticsearch has no case data to query (the
backend's ES client is the workflow-run store), so there is no elk_query.
"""
from __future__ import annotations

import contextvars
import json
import re
import threading
import time

from . import actions, keys
from .actions import ActionError

SOURCES_CAP = 200
RAW_LIMIT_DEFAULT, RAW_LIMIT_MAX = 50, 200
CELL_MAX = 500
# characters of rows per answer. Under the chat's own cut of a tool result (investigate.
# _MAX_TOOL_RESULT_CHARS * 2 = 12,000): rows past it were cut away with the summary after
# them, and the model read a cut sample as the whole (review 2026-12-20).
RESULT_BUDGET = 9_000
HOSTS_MAX = 5                    # hosts one raw_query reads
FLOWS_MAX = 10                   # flows one raw_query reads (a host collected twice is two)
COLLECT_HOSTS_MAX = 10
_COL_RE = re.compile(r"[^`\x00-\x1f]{1,128}")              # goes between backticks
_PARAM_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")      # build_artifact_spec keeps only these
_TIME_NAME = re.compile(r"time|date|stamp|created|modified|written", re.I)
_TIME_FIRST = ("EventTime", "TimeCreated", "Timestamp", "Time", "timestamp", "CreateTime", "Mtime")
# What the Collection page leaves out of its artifact list (get_artifact_definitions).
_NOT_COLLECTABLE = re.compile(r"^(Server|Admin|Demo)\.|Monitor")
# The chat collects EVIDENCE; it never runs commands or changes an endpoint. Velociraptor
# says which artifacts run programs (EXECVE: PowerShell, CmdShell, BashShell, Quarantine
# -- checked on the server, 2026-12-20); remediation artifacts are refused by name too,
# since one may change a machine through VQL alone. Data an attacker planted in a log can
# steer a proposal: such an artifact must be started on the Collection page by a person.
_CHANGES = re.compile(r"(?i)(remediat|quarantin|\bkill|delete|remove|cleanup|uninstall|disable|"
                      r"shell\b|powershell|cmdshell|execute)")


def _vs():
    from services import vql_safety            # late: keeps this module importable alone
    return vql_safety


def _q(v) -> str:
    return "'" + _vs().escape_vql_string(v) + "'"


def _vql(query, env=None, timeout=60, max_row=1000) -> list:
    """Rows of one VQL query; `env` values are bound as variables, never put in the
    text. Raises RuntimeError when Velociraptor is not reachable."""
    from pyvelociraptor import api_pb2, api_pb2_grpc
    from services.velociraptor_service import setup_velociraptor_connection
    channel = setup_velociraptor_connection()
    if not channel:
        raise RuntimeError("Velociraptor is not reachable")
    try:
        req = api_pb2.VQLCollectorArgs(
            max_wait=10, max_row=max_row,
            env=[api_pb2.VQLEnv(key=k, value=str(v)) for k, v in (env or {}).items()],
            Query=[api_pb2.VQLRequest(VQL=query)])
        rows = []
        for r in api_pb2_grpc.APIStub(channel).Query(req, timeout=timeout):
            if r.Response:
                data = json.loads(r.Response)
                rows.extend(data if isinstance(data, list) else [data])
        return rows
    finally:
        channel.close()


def _tool(fn):
    """A read tool never raises: the model gets {"error"} it can act on."""
    def run(case_id, args):
        try:
            return fn(case_id, args if isinstance(args, dict) else {})
        except ActionError as e:
            return {"error": str(e)}
        except Exception as e:                           # noqa: BLE001 -- Velociraptor/Timesketch down, odd row
            return {"error": f"{fn.__name__} failed: {type(e).__name__}: {e}"[:400]}
    run.__name__ = fn.__name__
    return run


# --- where the case's raw data is -------------------------------------------------

def _is_flow(x) -> bool:
    return _vs().is_valid_flow_id(x) or _derived(x)


def _derived(x) -> bool:
    """F.xxx.H: a hunt's flow, or an offline import's flow that only looks like one."""
    return x.startswith("F.") and x.endswith(".H") and _vs().is_valid_hunt_id("H." + x[2:-2])


def _locators(det):
    """(flow ids, hunt ids, client ids) a member run records (see velociraptor_routes.
    _adopt_locators_of_run for the shapes)."""
    flows, hunts, cids = set(), set(), set()
    for key in ("flow_id", "offline_flow_id", "hunt_id", "offline_hunt_id"):
        v = det.get(key)
        for x in (v if isinstance(v, list) else str(v or "").split(",")):
            x = str(x).strip()
            if _derived(x):
                hunts.add("H." + x[2:-2])
                flows.add(x)                 # an offline import's F.xxx.H is a flow, not a hunt
            elif _vs().is_valid_flow_id(x):
                flows.add(x)
            elif _vs().is_valid_hunt_id(x):
                hunts.add(x)
    for c in list(det.get("client_ids") or []) + [det.get("client_id")] + list(_names(det)):
        if isinstance(c, str) and _vs().is_valid_client_id(c):
            cids.add(c)
    return flows, hunts, cids


def _names(det) -> dict:
    h = det.get("hostnames")
    return h if isinstance(h, dict) else {}


def _cid_of(g, aid):
    e = g.entities.get(aid)
    for c in (str(aid).split("asset:endpoint:", 1)[-1], ((e.attrs or {}) if e else {}).get("client_id")):
        if isinstance(c, str) and _vs().is_valid_client_id(c):
            return c
    return None


def _graph_clients(g) -> dict:
    """{client id: host label} for every case host that has a Velociraptor client."""
    out = {}
    for e in g.entities.values():
        if e.type == "asset":
            c = _cid_of(g, e.id)
            if c:
                out[c] = e.label or c
    return out


def _client_of(g, labels, name) -> str:
    n = str(name or "").strip()
    if n in labels:
        return n
    try:
        cid = _cid_of(g, actions._host(g, n)[0])
    except ActionError:
        cid = None
    if not cid:                      # a host only a hunt names: by its recorded name
        hits = [c for c, lb in labels.items() if keys.norm_host(lb) == keys.norm_host(n)]
        cid = hits[0] if len(hits) == 1 else None
    if not cid:
        raise ActionError(f"no Velociraptor client for host '{n}' in this case")
    return cid


def _usec_iso(v):
    try:
        from datetime import datetime, timezone
        return datetime.fromtimestamp(int(v) / 1e6, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if v else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


_FLOW_COLS = ("Cid, session_id AS FlowId, artifacts_with_results AS Sources, "
              "total_collected_rows AS Rows, create_time AS Created")


def _index(case_id):
    """(sources, {client id: label}, graph): every artifact source the case's
    Velociraptor flows hold, one small flows() projection per server query -- no rows
    travel. shortcut: the caller's Velociraptor org only (velo_org), as actions.py."""
    st = actions._store()
    d = st.get_case(case_id)
    if not d:
        raise ActionError("case not found")
    g = st.view_graph(case_id, d, scoped=False)
    labels = _graph_clients(g)
    flows, hunts = set(), set()
    from services.workflow_service import get_automation_run
    for rid in st._members_for_case(case_id, d):
        det = (get_automation_run(rid, with_logs=False) or {}).get("details") or {}
        f, h, c = _locators(det)
        flows |= f
        hunts |= h
        for cid in c:
            labels.setdefault(cid, _names(det).get(cid) or cid)
    ids = lambda xs: ", ".join(_q(x) for x in sorted(xs))  # noqa: E731
    rows = []
    if flows and labels:
        rows += _vql("SELECT * FROM foreach(row={SELECT client_id AS Cid FROM clients() WHERE client_id IN ("
                     + ids(labels) + ")}, query={SELECT " + _FLOW_COLS + " FROM flows(client_id=Cid) "
                     "WHERE session_id IN (" + ids(flows) + ")}) LIMIT 1000")
    for h in sorted(hunts)[:20]:
        # a hunt can span the fleet: only the case's hosts, when the case knows them
        where = f" WHERE ClientId IN ({ids(labels)})" if labels else ""
        rows += _vql("SELECT * FROM foreach(row={SELECT ClientId AS Cid, FlowId AS Fid FROM hunt_flows(hunt_id="
                     + _q(h) + ")" + where + "}, query={SELECT " + _FLOW_COLS
                     + " FROM flows(client_id=Cid, flow_id=Fid)}) LIMIT 1000")
    from .mappers import SUPPORTED_ARTIFACTS
    out, seen = [], set()
    for r in rows:
        cid, fid = str(r.get("Cid") or ""), str(r.get("FlowId") or "")
        if not (_vs().is_valid_client_id(cid) and _is_flow(fid)):
            continue
        for src in r.get("Sources") or []:
            if not isinstance(src, str) or (cid, fid, src) in seen \
                    or not all(_vs().is_valid_artifact_name(p) for p in src.split("/", 1)):
                continue
            seen.add((cid, fid, src))
            out.append({"host": labels.get(cid) or cid, "client_id": cid, "flow_id": fid, "artifact": src,
                        "mapped": src.split("/")[0].lower() in SUPPORTED_ARTIFACTS,
                        "flow_rows": r.get("Rows"), "collected": _usec_iso(r.get("Created"))})
    out.sort(key=lambda e: (e["host"].lower(), e["artifact"].lower(), e["collected"] or ""))
    return out, labels, g


@_tool
def raw_sources(case_id, a):
    entries, _labels, _g = _index(case_id)
    host, want = str(a.get("host") or "").strip(), str(a.get("artifact") or "").strip().lower()
    hits = [e for e in entries if want in e["artifact"].lower()
            and (not host or e["client_id"] == host or keys.norm_host(e["host"]) == keys.norm_host(host))]
    return {"total": len(hits), "shown": min(len(hits), SOURCES_CAP), "truncated": len(hits) > SOURCES_CAP,
            "hosts": len({e["client_id"] for e in hits}), "raw_only": sum(1 for e in hits if not e["mapped"]),
            "sources": hits[:SOURCES_CAP],
            "note": "mapped = in the case graph; raw-only = never analysed: read it with raw_query "
                    "(artifact + hosts + a time range or a value). flow_rows counts the whole flow."}


# --- reading one source -----------------------------------------------------------

def _cell(v):
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return v if len(s) <= CELL_MAX else s[:CELL_MAX] + f"… [{len(s) - CELL_MAX} more chars]"


def _time_field(sample):
    for c in sorted(sample, key=lambda c: c not in _TIME_FIRST):
        v = sample[c]
        if _TIME_NAME.search(c) and isinstance(v, (str, int, float)) and keys.to_utc_dt(v) is not None:
            return c
    return None


def _source(e) -> str:
    return f"source(client_id={_q(e['client_id'])}, flow_id={_q(e['flow_id'])}, artifact={_q(e['artifact'])})"


def _when(a, key):
    v = a.get(key)
    if not v:
        return None
    t = keys.to_utc_dt(v)
    if t is None:
        raise ActionError(f"{key} must be an ISO time, e.g. 2026-06-20T14:05:00Z")
    return t


def _filters(a):
    """The arguments, checked before anything reaches Velociraptor."""
    art = str(a.get("artifact") or "").strip()
    if not art or not all(_vs().is_valid_artifact_name(p) for p in art.split("/", 1)):
        raise ActionError("artifact must be an artifact source name as raw_sources lists it (Artifact or Artifact/Source)")
    limit, err = _vs().whole_number(RAW_LIMIT_DEFAULT if a.get("limit") in (None, "") else a["limit"],
                                    "limit", 1, RAW_LIMIT_MAX)
    if err:
        raise ActionError(err)
    where = a.get("where") or {}
    if not isinstance(where, dict) or len(where) > 10 \
            or not all(isinstance(v, (str, int, float, bool)) for v in where.values()):
        raise ActionError("where must be {column: value} (at most 10, plain values)")
    cols = a.get("columns") or []
    cols = [cols] if isinstance(cols, str) else cols
    if not isinstance(cols, list) or len(cols) > 40:
        raise ActionError("columns must be a list of at most 40 column names")
    return {"artifact": art, "limit": limit, "where": {str(k): str(v) for k, v in where.items()},
            "columns": [str(c) for c in cols], "contains": str(a.get("contains") or "").strip()[:200],
            "start": _when(a, "start"), "end": _when(a, "end"),
            "time_field": str(a.get("time_field") or "").strip()}


def _build(e, sample, f, n):
    """(VQL, env, time column) for one flow's source, filtered server-side."""
    cols = [c for c in sample if _COL_RE.fullmatch(c)]

    def col(c):
        if c not in cols:
            raise ActionError(f"{e['artifact']} has no column '{c}' (it has: {', '.join(cols[:40])})")
        return f"`{c}`"
    env, conds, tf = {}, [], None
    if f["start"] or f["end"]:
        tf = f["time_field"] or _time_field(sample)
        if not tf:
            raise ActionError(f"no time column found in {e['artifact']}: pass time_field (one of: {', '.join(cols[:40])})")
        for key, op, name in (("start", ">=", "RawStart"), ("end", "<=", "RawEnd")):
            if f[key]:
                conds.append(f"timestamp(epoch={col(tf)}) {op} timestamp(epoch={name})")
                env[name] = f[key].strftime("%Y-%m-%dT%H:%M:%SZ")
    for i, (k, v) in enumerate(f["where"].items()):
        conds.append(f"lowcase(string=format(format='%v', args=[{col(k)}])) = RawWhere{i}")
        env[f"RawWhere{i}"] = v.lower()
    if f["contains"]:
        every = [f"`{c}`" for c in cols[:60]]
        conds.append(f"format(format='{' '.join(['%v'] * len(every))}', args=[{', '.join(every)}]) =~ RawText")
        env["RawText"] = "(?i)" + re.escape(f["contains"])     # RE2 takes \ + any punctuation as itself
    proj = ", ".join(col(c) for c in f["columns"]) or "*"
    vql = f"SELECT {proj} FROM {_source(e)}" + (" WHERE " + " AND ".join(conds) if conds else "") + f" LIMIT {int(n)}"
    return vql, env, tf


@_tool
def raw_query(case_id, a):
    f = _filters(a)
    entries, labels, g = _index(case_id)
    targets = [e for e in entries if e["artifact"].lower() == f["artifact"].lower()]
    if not targets:
        raise ActionError(f"no flow of this case holds {f['artifact']}: raw_sources lists what was collected, "
                          "collect_artifact fetches what is missing")
    hosts = a.get("hosts") or ([a["host"]] if a.get("host") else [])
    hosts = [hosts] if isinstance(hosts, str) else list(hosts)
    if hosts:
        if len(hosts) > HOSTS_MAX:
            raise ActionError(f"at most {HOSTS_MAX} hosts per query")
        cids = {_client_of(g, labels, h) for h in hosts}
        targets = [e for e in targets if e["client_id"] in cids]
        if not targets:
            raise ActionError(f"{f['artifact']} was not collected on {', '.join(map(str, hosts))}")
    elif len({e["client_id"] for e in targets}) > HOSTS_MAX:
        raise ActionError(f"{f['artifact']} is on {len({e['client_id'] for e in targets})} hosts: "
                          f"name up to {HOSTS_MAX} in hosts")
    rows, used, truncated, tf = [], 0, False, None
    for i, e in enumerate(targets[:FLOWS_MAX]):
        probe = _vql(f"SELECT * FROM {_source(e)} LIMIT 1", max_row=1)
        if not probe or not isinstance(probe[0], dict):
            continue
        need = f["limit"] - len(rows)
        vql, env, tf = _build(e, probe[0], f, need + 1)
        got = _vql(vql, env, max_row=need + 1)
        for r in got:
            row = {"_host": e["host"], **{k: _cell(v) for k, v in r.items()}}
            size = len(json.dumps(row, default=str))
            if len(rows) >= f["limit"] or used + size > RESULT_BUDGET:
                truncated = True
                break
            rows.append(row)
            used += size
        if truncated or len(rows) >= f["limit"]:
            truncated = truncated or i + 1 < len(targets)
            break
    truncated = truncated or len(targets) > FLOWS_MAX
    # summary FIRST: a reader that cuts the JSON short still learns it is a sample
    return {"returned": len(rows), "truncated": truncated,
            "query_summary": {"artifact": f["artifact"], "hosts": sorted({e["host"] for e in targets}),
                              "flows": min(len(targets), FLOWS_MAX), "time_field": tf,
                              "start": a.get("start"), "end": a.get("end"), "contains": f["contains"] or None,
                              "where": f["where"] or None, "columns": f["columns"] or "all",
                              "limit": f["limit"], "cell_cap": CELL_MAX}, "rows": rows}


# --- Timesketch: the case's sketch, searched for one thing --------------------------

_TS_FIELDS = ("datetime", "timestamp_desc", "message", "data_type", "hostname", "computer_name",
              "username", "source_short", "filename", "tag")


def _phrase(s) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ts_query(text, host, lo, hi) -> str:
    """A Lucene query from the arguments: text and host as quoted phrases (no operator
    the model writes reaches the search), times from parsed datetimes only."""
    parts = []
    if text:
        parts.append(_phrase(text))
    if host:
        parts.append(f"(hostname:{_phrase(host)} OR computer_name:{_phrase(host)})")
    if lo or hi:
        fmt = "%Y-%m-%dT%H:%M:%S"
        parts.append(f"datetime:[{lo.strftime(fmt) if lo else '*'} TO {hi.strftime(fmt) if hi else '*'}]")
    return " AND ".join(parts)


def _case_sketches(case_id) -> dict:
    """{sketch id: timeline ids, or None for all}: the case's own sketch (one case is
    one sketch, timesketch_service.case_sketch_name) and any sketch a member run names,
    read as narrowly as fusion reads it (the run's own timelines when it recorded them)."""
    from config import TIMESKETCH_CONFIG
    from services.timesketch_service import case_sketch_name, find_sketch_by_name
    from services.workflow_service import get_automation_run
    out = {}

    def add(sid, tls):
        try:
            sid = int(sid)
        except (TypeError, ValueError):
            return
        out[sid] = None if (tls is None or (sid in out and out[sid] is None)) \
            else sorted(set(out.get(sid) or []) | {int(t) for t in tls})
    name = case_sketch_name(case_id)
    if name:
        add(find_sketch_by_name(name, TIMESKETCH_CONFIG), None)
    st = actions._store()
    for rid in st._members_for_case(case_id, st.get_case(case_id) or {}):
        det = (get_automation_run(rid, with_logs=False) or {}).get("details") or {}
        sid = det.get("sketch_id") or (find_sketch_by_name(det["sketch_name"], TIMESKETCH_CONFIG)
                                       if det.get("sketch_name") and det["sketch_name"] != name else None)
        add(sid, det.get("timeline_ids") or None)
    return out


@_tool
def timesketch_query(case_id, a):
    lo, hi = _when(a, "start"), _when(a, "end")
    limit, err = _vs().whole_number(RAW_LIMIT_DEFAULT if a.get("limit") in (None, "") else a["limit"],
                                    "limit", 1, RAW_LIMIT_MAX)
    if err:
        raise ActionError(err)
    q = _ts_query(str(a.get("text") or a.get("contains") or "").strip()[:200],
                  str(a.get("host") or "").strip()[:200], lo, hi)
    if not q:
        raise ActionError("timesketch_query needs text, a host or a time range")
    sketches = _case_sketches(case_id)
    if not sketches:
        return {"rows": [], "returned": 0, "truncated": False, "note": "this case has no Timesketch timeline"}
    from config import TIMESKETCH_CONFIG
    from services.timesketch_service import _connect_timesketch_api
    from timesketch_api_client import search as ts_search
    api = _connect_timesketch_api(TIMESKETCH_CONFIG)
    if not api:
        raise ActionError("Timesketch is not reachable")
    rows, total = [], 0
    try:
        for sid, tls in list(sketches.items())[:3]:
            s = ts_search.Search(sketch=api.get_sketch(sid))
            s.from_manual(query_string=q, max_entries=limit + 1 - len(rows))
            if tls:
                s.indices = tls
                if s.indices == "_all":          # none of its timelines left: the client widens to all
                    continue
            res = s.to_dict() or {}
            total += int(((res.get("meta") or {}).get("es_total_count")) or 0)
            for o in res.get("objects") or []:
                src = (o or {}).get("_source") or {}
                rows.append({"sketch": sid, **{k: _cell(src[k]) for k in _TS_FIELDS if src.get(k) not in (None, "", [])}})
    finally:
        try:
            api.session.close()
        except Exception:                                # noqa: BLE001
            pass
    return {"returned": min(len(rows), limit), "total_matches": total,
            "truncated": len(rows) > limit or total > limit, "query_summary": {"query": q, "sketches": list(sketches)},
            "rows": rows[:limit]}


def read_file(case_id, a) -> dict:
    from . import external_logs
    return external_logs.read_file(case_id, a.get("file"), keys.to_utc_dt(a["start"]) if a.get("start") else None, a.get("minutes") or 10,
                              a.get("contains"), a.get("line") or 1, question=a.get("question") or "")


def table(case_id, a) -> dict:
    from . import external_logs
    return external_logs.table(case_id, a.get("file"), a.get("by") or "", a.get("value") or "", a.get("where"), a.get("columns"),
                               a.get("sort") or "max")


READ_TOOLS = {
    "table": (_tool(table), "one attached file as a table, also of a kind that no detection knows (a business system, an own "
                            'application). {}: the files of the case. {"file":"<name>"}: its columns, their most frequent values, lowest and highest number. '
                            '{"file":"<name>","by":"<column, or two with a comma>","value":"<number column>","sort":"max|min|sum|count|spread"}: '
                            "one line for each value with count, min, max and sum; spread = the largest difference between min and max. "
                            '{"file":"<name>","columns":["<column>",...],"value":"<sort by this number>","where":{"<column>":"<value>"}}: '
                            "the rows, the largest first. `where` also works with `by`"),
    "read_file": (_tool(read_file), "one attached file in order of time, from a time on: what stands before and after a hit of `logs`, "
                                    "with or without a detection. files_of_the_case names the files. args "
                                    '{"file":"<name>","start":"<ISO>","minutes":10,"contains":"<optional words>"}; '
                                    'a text document: {"file":"<name>","line":1,"contains":"<optional>"}; a picture: '
                                    '{"file":"<name>","question":"<what to look for in it>"}'),
    "raw_sources": (raw_sources, "what raw data the case's Velociraptor collections hold, per host and "
                                 "artifact source, and whether it reaches the case graph (mapped) or is "
                                 'raw-only. args {"host":"<optional>","artifact":"<optional name part>"}'),
    "raw_query": (raw_query, "rows of ONE collected artifact source on one or a few case hosts, filtered "
                             'in Velociraptor. args {"artifact":"<as raw_sources lists it>","hosts":["<host>"],'
                             '"start":"<ISO>","end":"<ISO>","time_field":"<optional>","contains":"<text/IP/hash>",'
                             f'"where":{{"<column>":"<value>"}},"columns":["..."],"limit":{RAW_LIMIT_DEFAULT}}} '
                             f"(limit <= {RAW_LIMIT_MAX}; cells cut at {CELL_MAX} chars)"),
    "timesketch_query": (timesketch_query, "events from the case's Timesketch timelines (every parsed event, "
                                           'not only tagged ones). args {"text":"<phrase/IP/hash>",'
                                           '"host":"<optional>","start":"<ISO>","end":"<ISO>","limit":50}'),
}


# --- collecting exactly the missing data ------------------------------------------

def checked_artifact(a):
    """-> (artifact, clean parameters, does it reach the case graph): what a card may run on a host or on the fleet."""
    art = str(a.get("artifact") or "").strip()
    if not _vs().is_valid_artifact_name(art):
        raise ActionError("name one Velociraptor artifact, e.g. Windows.EventLogs.EvtxHunter")
    if _NOT_COLLECTABLE.search(art):
        raise ActionError(f"{art} is not one the Collection page runs on a host")
    if re.search(r"(?i)\.Memory\.(Acquisition|AVML)|WinPmem", art):
        # a plain collection cuts a memory dump short (containment.py): the memory card
        raise ActionError("memory is captured with containment_collect_memory {\"host\"} (the whole "
                          "image, then its analysis), not with collect_artifact")
    if _CHANGES.search(art):
        raise ActionError(f"{art} runs commands or changes the endpoint: start it on the Collection page "
                          "if you mean to (the chat only collects evidence)")
    params = a.get("parameters") or {}
    if not isinstance(params, dict) or len(params) > 30:
        raise ActionError("parameters must be {name: value} (at most 30)")
    try:
        defs = _vql(f"SELECT name, type, parameters, required_permissions, implied_permissions "
                    f"FROM artifact_definitions(names=[{_q(art)}])", max_row=5)
    except Exception as e:                               # noqa: BLE001
        raise ActionError(f"Velociraptor could not be asked about {art}: {e}") from None
    df = next((x for x in defs if isinstance(x, dict) and x.get("name") == art), None)
    if not df:
        raise ActionError(f"Velociraptor has no artifact '{art}' (a custom one must be added there first)")
    if str(df.get("type") or "").lower() != "client":
        raise ActionError(f"{art} is a {df.get('type') or 'non-client'} artifact, not one that runs on a host")
    perms = {str(p).upper() for p in list(df.get("required_permissions") or []) + list(df.get("implied_permissions") or [])}
    if "EXECVE" in perms:
        raise ActionError(f"{art} runs programs on the endpoint (EXECVE): start it on the Collection page "
                          "if you mean to (the chat only collects evidence)")
    known = [p.get("name") for p in df.get("parameters") or [] if isinstance(p, dict) and p.get("name")]
    clean = {}
    for k, v in params.items():
        if k not in known or not _PARAM_RE.fullmatch(str(k)):
            raise ActionError(f"{art} has no parameter '{k}' (it takes: {', '.join(known[:30]) or 'none'})")
        v = ("Y" if v else "N") if isinstance(v, bool) else str(v) if isinstance(v, (int, float)) else v
        # values are quoted by build_artifact_spec (_vql_quote); a newline is kept for YARA rules
        if not isinstance(v, str) or len(v) > 4000 or any(ord(c) < 0x20 and c not in "\n\t" for c in v):
            raise ActionError(f"parameter {k}: a text value of at most 4000 characters")
        clean[k] = v
    from .mappers import SUPPORTED_ARTIFACTS
    mapped = art.lower() in SUPPORTED_ARTIFACTS
    return art, clean, mapped


def _prep_collect_artifact(case_id, d, g, a):
    art, clean, mapped = checked_artifact(a)
    hosts = a.get("hosts") or []
    hosts = [hosts] if isinstance(hosts, str) else list(hosts)
    if not hosts:
        raise ActionError("name the case hosts to collect from")
    if len(hosts) > COLLECT_HOSTS_MAX:
        raise ActionError(f"at most {COLLECT_HOSTS_MAX} hosts: for more, run a hunt")
    labels = _graph_clients(g)
    cids = list(dict.fromkeys(_client_of(g, labels, h) for h in hosts))
    minutes = 30 if a.get("minutes") is None else a.get("minutes")
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= 1440:
        raise ActionError("minutes must be a whole number between 1 and 1440")
    names = [labels.get(c) or c for c in cids]
    return ({"artifact": art, "parameters": clean, "client_ids": cids, "hosts": names, "minutes": minutes},
            f"Collect {art} from {', '.join(names[:3])}" + (f" +{len(names) - 3}" if len(names) > 3 else ""),
            [("Artifact", "", art)]
            # every value IN FULL: the analyst approves exactly what will run (a value can be long)
            + ([(f"Parameter {k}", "", v) for k, v in clean.items()] or [("Parameters", "", "the artifact's defaults")])
            + [
             ("Hosts", "", ", ".join(names[:10])),
             ("Runs for", "", f"up to {minutes} min"),
             ("Results", "", "attached to this case and re-analysed when they land" if mapped else
              "raw data: read with raw_query when it lands (not added to the case graph)")], {})


def _finish(run_id, cid, fid, minutes, poll=20):
    """Close the run when its flow ends in Velociraptor, or when the time is up (the
    flow keeps running there, as a collection's does), so watch_and_fuse re-analyses."""
    from services.workflow_service import add_log_to_run, update_run_status
    st, done = actions._store(), None
    deadline = time.monotonic() + minutes * 60 + 120
    while time.monotonic() < deadline:
        done = st._flows_final(cid, [fid])
        if done is not None:
            break
        time.sleep(poll)
    add_log_to_run(run_id, f"[Velociraptor] {fid}: " + (
        f"finished, {done.get(fid, 0)} row(s)" if done is not None else
        f"still running after {minutes} min; it finishes in Velociraptor and raw_query reads it there"), "info")
    update_run_status(run_id, "completed", progress=100, details={"flow_rows": (done or {}).get(fid)})


def _apply_collect_artifact(case_id, a):
    # create_collections is what the Collection page's pipeline tasks a client with:
    # its OS filter, offline-tool check, run limits and parameter quoting all apply.
    # One adopt-shaped run per host (flow_id + client_id): the fuse reads such a run
    # through _velo_hunt_contribution, mapped artifacts only, so a raw-only one adds
    # nothing to the graph and raw_query finds it as a case member's flow.
    from services.agentic.collectors import create_collections
    from services.workflow_service import create_automation_run, update_run_status
    art = a["artifact"]
    settings = {"artifact_params": {art: dict(a.get("parameters") or {})}, "case_id": case_id,
                "timeout": a["minutes"] * 60}
    run_ids = []
    for cid, label in zip(a["client_ids"], a["hosts"]):
        rid = create_automation_run(
            "velociraptor_adopt", f"Collect {art} from {label} (case chat)",
            details={"client_id": cid, "client_ids": [cid], "hostnames": {cid: label}, "is_agentic": False,
                     "collect_artifact": art, "parameters": dict(a.get("parameters") or {})},
            case_id=case_id)
        fid = next((r.get("flow_id") for r in create_collections(rid, [art], settings, [cid]) or []
                    if r.get("flow_id")), None)
        if not fid:
            update_run_status(rid, "failed", error=f"Velociraptor did not start {art} on {label}")
            continue
        update_run_status(rid, "running", details={"flow_id": fid})
        ctx = contextvars.copy_context()             # this request's Velociraptor org goes with the thread
        threading.Thread(target=ctx.run, args=(_finish, rid, cid, fid, a["minutes"]), daemon=True).start()
        run_ids.append(rid)
    if not run_ids:
        raise ActionError(f"Velociraptor did not start {art} on any host (the run logs on the Workflows page say why)")
    return actions._watch(case_id, run_ids)


ACTIONS = {"collect_artifact": (_prep_collect_artifact, _apply_collect_artifact, actions._revert_run)}
SIGNATURES = {
    "collect_artifact": '{"artifact":"<existing Velociraptor artifact>","hosts":["<case host>",...],'
                        '"parameters":{"<name>":"<value>"},"minutes":30}  (one artifact, e.g. an EVTX hunt '
                        "between dates for an IP, a file glob, netstat; raw results: read them with raw_query)",
}
