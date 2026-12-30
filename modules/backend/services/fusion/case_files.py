"""Evidence the analyst attaches to a case — screenshots, e-mails, logs,
exports from TimeSketch / Kibana / IRIS (plan step 6).

Every item has a NAME and a DESCRIPTION (both required), the file (original file
name, size, type, SHA-256), and what it belongs to: host, time, source, and —
when attached from a Timeline event — that event. Stored on the appliance under
DATA_DIR/<case_id>/<id>; described in the case details under "case_files".

The model never sees an item: what evidence shows is already in the Timeline it
reads. The case's switch puts the items, pictures included, in the report only.

LOG DATA is the exception (`data_type` set: a SIEM, firewall, EDR, IdP or proxy
export). Its content is in no Timeline, so it is parsed into a case run
(external_logs.start) and fused like a collection; the item's `ai` switch ("Use
in analysis") takes it in or out of the next Refusion.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import uuid
import zipfile

DATA_DIR = "/app/data/case_files"
MAX_BYTES = 100 * 1024 * 1024
SOURCES = ("timeline", "timesketch", "kibana", "iris", "velociraptor", "memory", "other")
_SOURCE_LABEL = {"timesketch": "TimeSketch", "kibana": "Kibana", "iris": "IRIS",
                 "velociraptor": "Velociraptor", "memory": "Volatile Memory"}
_IMAGE = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")
_TEXT = (".txt", ".log", ".csv", ".tsv", ".json", ".jsonl", ".eml", ".md", ".xml", ".yaml", ".yml",
         ".ini", ".cfg", ".conf", ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".vbs", ".js", ".html", ".htm")
_ID = re.compile(r"[0-9a-f]{12}")


def _store():
    from . import store
    return store


# data_type of a Velociraptor offline collection added as External data. It is not
# parsed as logs: it goes through Velociraptor -> Offline collection -> Import's own
# path (import into Velociraptor, then fuse), on a velociraptor_upload run.
VELOCIRAPTOR = "velociraptor"


def is_velociraptor_collection(path) -> bool:
    """The collector's zip holds collection_context.json; an encrypted one wraps
    everything in a top-level data.zip (offline_collector.importer reads both)."""
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except Exception:                                      # noqa: BLE001 — not a zip
        return False
    if "hunt_info.json" in names:
        # A Full hunt download (one collection per host) is imported into Velociraptor
        # whole, like an offline collection (ImportCollection's hunt branch). A Summary
        # has no per-host collections: its results/ rows are read as the hunt instead
        # (external_logs.hunt_results).
        return any(n.endswith("/collection_context.json") for n in names)   # Host-C.x/ (or /F.y/)
    return "data.zip" in names or any(n.rsplit("/", 1)[-1] == "collection_context.json" for n in names)


UPLOADS_DIR = "/data/uploads"   # tusd's filestore, as the backend sees it


def finished_upload(upload_id):
    """Path of a chunked case-file upload tusd has fully received, else None.
    Complete means the file on disk is the announced size (tusd's filestore leaves
    .info's Offset at 0). The id is tusd's own hex name, checked so it can never
    point outside the upload dir; the purpose must be "case_file"."""
    import json
    if not re.fullmatch(r"[0-9a-f]{16,64}", str(upload_id or "")):
        return None
    path = os.path.join(UPLOADS_DIR, upload_id)
    try:
        with open(path + ".info") as fh:
            info = json.load(fh)
        if (info.get("MetaData") or {}).get("purpose") == "case_file" \
                and os.path.getsize(path) == int(info.get("Size", -1)):
            return path
    except (OSError, ValueError, TypeError):
        pass
    return None


def add_velociraptor_upload(case_id, run_id, name, description, file_name, size) -> dict:
    """List a collection uploaded from External data through the resumable
    Velociraptor upload (no 100 MB cap; the tus hook calls this when it opens the
    run). The import keeps no copy of the zip, so the item has no file of its own:
    it is the run, shown and switched like any External data item."""
    st = _store()
    if not st.get_case(case_id):
        return {"error": "case not found"}
    fname = _clean_file_name(file_name)
    item = {"id": uuid.uuid4().hex[:12], "name": _s(name, 200) or fname, "description": _s(description, 1000),
            "file_name": fname, "size": int(size or 0), "sha256": "", "kind": "other", "ai": True,
            "host": "", "time": "", "source": "velociraptor", "source_other": "", "finding_id": "",
            "finding_title": "", "added_at": st._now_iso(), "data_type": VELOCIRAPTOR, "run_id": run_id,
            "stored": False}
    st._mutate_list_field(case_id, "case_files", lambda v: (v if isinstance(v, list) else []) + [item])
    st._report_behind(case_id)
    st.log_case_event(case_id, "Evidence added", "info",
                      f"{item['name']} — {fname} ({item['size']:,} bytes) · Velociraptor offline collection, "
                      f"uploading and importing in run {run_id}")
    return item


def _start_velociraptor_import(case_id, item, path) -> str:
    """Import the collection like Velociraptor -> Offline collection -> Import, in
    the background, on a velociraptor_upload run of this case."""
    import threading
    from services.workflow_service import add_log_to_run, create_automation_run, update_run_status
    rid = create_automation_run("velociraptor_upload", f"Velociraptor offline collection: {item['name']}",
                                details={"filename": item["file_name"], "file_id": item["id"],
                                         "size_bytes": item["size"], "use_in_analysis": True,
                                         "added_from": "external_data"}, case_id=case_id)
    # The importer deletes the file it is given. This one is the case's evidence
    # copy (its SHA-256 is on record), so it gets a link of its own.
    work_path = path + ".import"
    try:
        os.link(path, work_path)
    except OSError:
        shutil.copyfile(path, work_path)
    add_log_to_run(rid, "Recognised in External data as a Velociraptor offline collection — "
                        "importing it like Velociraptor → Offline collection → Import")
    update_run_status(rid, "running", progress=10)

    def work():
        try:
            from routes.upload_routes import import_offline_collection
            import_offline_collection(work_path, item["file_name"], rid)
        except Exception as e:                             # noqa: BLE001 — the run must end
            add_log_to_run(rid, f"Import error: {e}", "error")
            update_run_status(rid, "failed", error=str(e))
        finally:
            if os.path.exists(work_path):
                os.remove(work_path)
    threading.Thread(target=work, daemon=True).start()
    return rid


def _dir(case_id) -> str:
    return os.path.join(DATA_DIR, re.sub(r"[^A-Za-z0-9_.-]", "_", str(case_id)))


def _kind(file_name) -> str:
    n = str(file_name or "").lower()
    return "image" if n.endswith(_IMAGE) else "text" if n.endswith(_TEXT) else "other"


def _clean_file_name(name) -> str:
    n = os.path.basename(str(name or "").replace("\\", "/")).replace("\x00", "").strip()
    return n[:200] or "file"


def _s(v, cap) -> str:
    return v.strip()[:cap] if isinstance(v, str) else ""


def listing(d) -> list:
    """The case's evidence. Cases from older versions have none; a damaged entry
    is skipped, never raised. Items from the first version of this feature (no
    title, no description) show their file name as the name."""
    raw = (d or {}).get("case_files") if isinstance(d, dict) else None
    out = []
    for x in raw if isinstance(raw, list) else []:
        if not (isinstance(x, dict) and _ID.fullmatch(str(x.get("id") or "")) and x.get("name")):
            continue
        fname = _s(x.get("file_name"), 200) or str(x["name"])
        out.append({"id": x["id"], "name": str(x["name"]), "description": _s(x.get("description"), 1000),
                    "file_name": fname, "size": int(x.get("size") or 0), "sha256": str(x.get("sha256") or ""),
                    "kind": x.get("kind") or _kind(fname), "ai": bool(x.get("ai")),
                    "host": _s(x.get("host"), 200), "time": _s(x.get("time"), 40),
                    "source": x.get("source") if x.get("source") in SOURCES else "other",
                    # "Other" says what it was: the analyst types it (required in the form)
                    "source_other": _s(x.get("source_other"), 100) if x.get("source") not in SOURCES
                    or x.get("source") == "other" else "",
                    "finding_id": _s(x.get("finding_id"), 100), "finding_title": _s(x.get("finding_title"), 300),
                    "links": links_of(x),
                    "added_at": x.get("added_at"), "added_by": x.get("added_by"),
                    "edited_by": x.get("edited_by"), "edited_at": x.get("edited_at"),
                    "data_type": x.get("data_type") or "", "run_id": _s(x.get("run_id"), 100),
                    # False: a collection uploaded straight into Velociraptor; no copy here.
                    "stored": x.get("stored") is not False})
    return out


def with_log_status(items) -> list:
    """Log-data items carry their parse run's state for the page: status, rows,
    alerts, how it was read (parser / llm / indicators) and any error."""
    from services.workflow_service import get_automation_run
    from .external_logs import inside_now
    for x in items:
        if not x.get("run_id"):
            continue
        run = get_automation_run(x["run_id"], with_logs=False) or {}
        det = run.get("details") or {}
        x["log"] = {"status": run.get("status") or "missing", "error": run.get("error") or "",
                    **{k: det.get(k) for k in ("format", "via", "rows", "alerts", "first_ts", "last_ts",
                                               "data_type", "leftover_lines", "row_errors", "facts", "lines",
                                               "description", "artifact_count", "inside", "not_read",
                                               "not_read_count", "read_window", "outside_window")}, **inside_now(x["run_id"])}
    return items


def inside(item) -> dict:
    """The files of an added archive: {"files": [{file, type, state, rows, alerts, why}], "total"}."""
    from services.workflow_service import get_automation_run
    from . import external_logs
    run = get_automation_run(item.get("run_id"), with_logs=False) or {}
    return external_logs.inside(item.get("run_id"), run.get("details") or {})


def case_log(d) -> list:
    """The case's Log tab: its own lines, and what the reader wrote about each added file. Read from the runs, not copied into the case: its log keeps 500 lines, and one archive
    writes more."""
    from services.storage.workflow_store import get_last_log_lines
    names = {x["run_id"]: x["name"] for x in listing(d) if x["run_id"]}
    read = [{"ts": f"{str(r['ts'])[:19]}Z", "action": f"External data · {names[r['run_id']]}",
             "status": r["level"] or "info", "detail": str(r["msg"])[:900]}
            for r in get_last_log_lines(names, str(d.get("log_cleared_at") or ""))] if names else []
    return sorted([*(d.get("activity_log") or []), *read], key=lambda e: str(e.get("ts") or "")[:19])


def path_of(case_id, file_id) -> str | None:
    if not _ID.fullmatch(str(file_id or "")):
        return None
    p = os.path.join(_dir(case_id), file_id)
    return p if os.path.isfile(p) else None


# One file can support several Timeline rows (one screenshot of a whole event, one
# extract for a story step): its links are a list. The first link stays in the old
# finding_id / finding_title fields, so every reader written for one link still works
# and files saved before keep theirs.
MAX_LINKS = 200


def _events(case_id, finding_ids) -> list:
    """Host, time and title of each Timeline row named, in order, unknown ones left
    out -- read from the case itself, never trusted from the browser (one graph load)."""
    st = _store()
    from .correlate import _part_ids
    g = st.load_graph(case_id)
    out, seen = [], set()
    for finding_id in finding_ids:
        # a part of a bundled row (one rule / file / detection) links to its ROW
        f = next((f for f in g.findings if finding_id in f.ids() or finding_id in _part_ids(f)), None)
        if f is None or f.id in seen:
            continue
        seen.add(f.id)
        hosts = []
        for a in f.asset_ids or []:
            e = g.entities.get(a)
            hosts.append(e.label if e is not None else a)
        out.append({"finding_id": f.id, "finding_title": f.title, "host": ", ".join(hosts), "time": f.ts or ""})
    return out


def _event(case_id, finding_id) -> dict | None:
    ev = _events(case_id, [finding_id])
    return ev[0] if ev else None


def links_of(x) -> list:
    """[{finding_id, finding_title}] of a stored item: its list, or its one old link."""
    raw = x.get("links") if isinstance(x.get("links"), list) else (
        [{"finding_id": x.get("finding_id"), "finding_title": x.get("finding_title")}] if x.get("finding_id") else [])
    out, seen = [], set()
    for v in raw:
        fid = _s((v or {}).get("finding_id") if isinstance(v, dict) else "", 100)
        if fid and fid not in seen:
            seen.add(fid)
            out.append({"finding_id": fid, "finding_title": _s(v.get("finding_title"), 300)})
    return out[:MAX_LINKS]


def add(case_id, stream, file_name, *, name, description, host="", time="", source="", finding_id="",
        source_other="", data_type="", src_path=None, finding_ids=None, added_by=None) -> dict:
    """Save one evidence file; its SHA-256 is computed while it is written. With a
    `data_type` it is log data: parsed in the background and used in the analysis.

    `src_path` instead of `stream`: a file the chunked (tus) upload already wrote,
    moved in rather than copied. That path has no MAX_BYTES cap -- it is how files
    over 100 MB arrive (upload_routes, purpose "case_file")."""
    from . import external_logs
    st = _store()
    if not st.get_case(case_id):
        return {"error": "case not found"}
    data_type = _s(data_type, 20)
    if data_type and data_type != "auto" and data_type not in external_logs.DATA_TYPES:
        return {"error": f"data_type must be auto or one of: {', '.join(external_logs.DATA_TYPES)}"}
    if data_type:
        # Log data starts a run, which a Closed case refuses. Checked before the
        # file is written, or the refusal would leave it on disk with no entry.
        from services.workflow_service import closed_case_error
        closed = closed_case_error(case_id)
        if closed:
            return {"error": closed}
    name, description = _s(name, 200), _s(description, 1000)
    link, links = {}, []
    wanted = [_s(x, 100) for x in ([finding_id] + list(finding_ids or [])) if _s(x, 100)][:MAX_LINKS]
    if wanted:
        links = _events(case_id, wanted)
        if not links:
            return {"error": "that Timeline event is not in the case any more — refresh and try again"}
        link = links[0]
    fname = _clean_file_name(file_name)
    if link and not name:
        # From a Timeline event the event says what it is about: the name is made
        # from it (no model involved) and the description is optional.
        word = {"image": "screenshot", "text": "log"}.get(_kind(fname), "file")
        name = f"{link['finding_title'].rsplit(' on ', 1)[0]} — {word}"[:200]
    if not name or (not description and not link):
        return {"error": "give the evidence a name and a description"}
    fid = uuid.uuid4().hex[:12]
    os.makedirs(_dir(case_id), exist_ok=True)
    dest, tmp = os.path.join(_dir(case_id), fid), os.path.join(_dir(case_id), fid + ".part")
    h, size = hashlib.sha256(), 0
    try:
        if src_path:
            shutil.move(src_path, tmp)
            with open(tmp, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    size += len(chunk)
                    h.update(chunk)
        else:
            with open(tmp, "wb") as out:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise ValueError(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB "
                                         f"-- larger files go through the shared uploader")
                    h.update(chunk)
                    out.write(chunk)
        if not size:
            raise ValueError("the file is empty")
        if data_type and data_type != external_logs.NOTES:
            from .storage_check import refusal
            full = refusal(tmp, fname)
            if full:
                raise ValueError(full)
        os.replace(tmp, dest)
    except ValueError as e:
        _unlink(tmp)
        return {"error": str(e)}
    item = {"id": fid, "name": name, "description": description, "file_name": fname, "size": size,
            "sha256": h.hexdigest(), "kind": _kind(fname), "ai": bool(data_type),
            "host": link.get("host") or _s(host, 200), "time": link.get("time") or _s(time, 40),
            "source": "timeline" if link else (source if source in SOURCES else "other"),
            "source_other": "" if link or source in SOURCES and source != "other" else _s(source_other, 100),
            "finding_id": link.get("finding_id", ""), "finding_title": link.get("finding_title", ""),
            "links": [{"finding_id": x["finding_id"], "finding_title": x["finding_title"]} for x in links],
            "added_at": st._now_iso(), "added_by": added_by or st._actor()}
    if data_type != external_logs.NOTES and is_velociraptor_collection(dest):
        # A Velociraptor collection is imported whatever the upload called it -- even with NO
        # log type chosen (External data) or classified as a generic file (chat: a collection
        # whose collection_context.json sits past the head bytes, on a non-seekable stream).
        # Without this it was stored but never imported, so the case had 0 hosts and the report
        # came out empty (ClickUp: "uploaded offline collector, report empty"). Only an explicit
        # "incident notes" choice still wins -- that is the customer's own account, not evidence.
        item.update(data_type=VELOCIRAPTOR, source="velociraptor", source_other="", ai=True)
        item["run_id"] = _start_velociraptor_import(case_id, item, dest)
    elif data_type:
        item["data_type"] = data_type
        item["run_id"] = external_logs.start(case_id, item, data_type)
    st._mutate_list_field(case_id, "case_files", lambda v: (v if isinstance(v, list) else []) + [item])
    st._report_behind(case_id)
    what = ("Velociraptor offline collection, importing" if item.get("data_type") == VELOCIRAPTOR
            else "log data, parsing")
    st.log_case_event(case_id, "Evidence added", "info",
                      f"{name} — {fname} ({size:,} bytes) · SHA-256 {item['sha256']}"
                      + (f" · linked to {item['finding_title']}" if link else "")
                      + (f" and {len(links) - 1} more Timeline event(s)" if len(links) > 1 else "")
                      + (f" · {what} in run {item['run_id']}" if item.get("run_id") else ""))
    return with_log_status([next(x for x in listing({"case_files": [item]}))])[0]


def update(case_id, file_id, fields) -> dict:
    """Edit name, description, host, time, source; finding_id "" unlinks every Timeline
    event; link_finding_id links one more, unlink_finding_id removes one. Name and
    description cannot be emptied."""
    st = _store()
    if not st.get_case(case_id):
        return {"error": "case not found"}
    fields = fields if isinstance(fields, dict) else {}
    if "name" in fields and not _s(fields.get("name"), 200):
        return {"error": "the name cannot be empty"}
    if "source" in fields and fields.get("source") not in SOURCES:
        return {"error": f"source must be one of: {', '.join(SOURCES)}"}
    found, old = {}, {}
    add_link = _events(case_id, [_s(fields.get("link_finding_id"), 100)]) if _s(fields.get("link_finding_id"), 100) else []
    if _s(fields.get("link_finding_id"), 100) and not add_link:
        return {"error": "that Timeline event is not in the case any more — refresh and try again"}

    def _relink(v, links):
        v["links"] = links[:MAX_LINKS]
        v["finding_id"] = links[0]["finding_id"] if links else ""
        v["finding_title"] = links[0]["finding_title"] if links else ""

    def _mutate(vals):
        vals = vals if isinstance(vals, list) else []
        for v in vals:
            if isinstance(v, dict) and v.get("id") == file_id:
                old.update(v)
                for k, cap in (("name", 200), ("description", 1000), ("host", 200), ("time", 40)):
                    if k in fields:
                        v[k] = _s(fields.get(k), cap)
                if "source" in fields:
                    v["source"] = fields["source"]
                    if fields["source"] != "other":
                        v["source_other"] = ""
                if "source_other" in fields and v.get("source") == "other":
                    v["source_other"] = _s(fields.get("source_other"), 100)
                if "ai" in fields:
                    v["ai"] = bool(fields.get("ai"))
                if "finding_id" in fields and not _s(fields.get("finding_id"), 100):
                    _relink(v, [])
                if add_link:
                    _relink(v, links_of(v) + [{"finding_id": add_link[0]["finding_id"],
                                               "finding_title": add_link[0]["finding_title"]}])
                    _relink(v, links_of(v))                   # de-duplicated
                if _s(fields.get("unlink_finding_id"), 100):
                    _relink(v, [x for x in links_of(v) if x["finding_id"] != _s(fields.get("unlink_finding_id"), 100)])
                a = st._attrib()
                v["edited_by"], v["edited_at"] = a["by"], a["at"]
                found.update(v)
        return vals

    st._mutate_list_field(case_id, "case_files", _mutate)
    if not found:
        return {"error": "no such evidence"}
    changed = [k for k in ("name", "description", "host", "time", "source", "source_other", "ai", "finding_id")
               if k in fields and old.get(k) != found.get(k)]
    if links_of(old) != links_of(found) and "finding_id" not in changed:
        changed.append("links")
    if "ai" in changed and found.get("run_id"):
        _use_in_analysis(case_id, found["run_id"], bool(found.get("ai")))
    if changed:
        if [k for k in changed if k != "ai" or found.get("run_id")]:   # the report can tell what stood in a log that is off now
            st._report_behind(case_id)
        st.log_case_event(case_id, "Evidence edited", "info", f"{found.get('name')}: {', '.join(changed)}")
    return next(x for x in listing({"case_files": [found]}))


def delete(case_id, file_id) -> dict:
    st = _store()
    if not st.get_case(case_id):
        return {"error": "case not found"}
    gone = {}

    def _mutate(vals):
        keep = []
        for v in vals if isinstance(vals, list) else []:
            (gone.update(v) if isinstance(v, dict) and v.get("id") == file_id else keep.append(v))
        return keep

    st._mutate_list_field(case_id, "case_files", _mutate)
    if not gone:
        return {"error": "no such evidence"}
    p = path_of(case_id, file_id)
    if p:
        _unlink(p)
    if gone.get("run_id"):
        _drop_log_run(case_id, gone["run_id"])
    st._report_behind(case_id)
    st.log_case_event(case_id, "Evidence deleted", "info",
                      f"{gone.get('name')} — {gone.get('file_name') or gone.get('name')} · SHA-256 {gone.get('sha256')}")
    return {"deleted": file_id}


def _use_in_analysis(case_id, run_id, on) -> None:
    """Log data switched in or out of the analysis. The run stays (its rows are kept);
    fusion reads the flag. Forgetting the run among the fused ones makes the case
    show "new data — Refusion" in either direction."""
    from services.workflow_service import get_automation_run, mutate_run_details
    # Details only, under the run lock. It used to read the status unlocked and write
    # it back with force=True, so a toggle landing as the parse finished put the
    # run back to "running" for good (never fused; failed by the next restart).
    mutate_run_details(run_id, lambda det: det.update(use_in_analysis=on))
    _forget_fused(case_id, run_id)
    # The old status write also armed the auto-fuse on a finished run; keep that.
    if (get_automation_run(run_id, with_logs=False) or {}).get("status") in ("completed", "success"):
        from . import autofuse
        autofuse.schedule(case_id, reason=f"log data switched {'in' if on else 'out'}")


def _forget_fused(case_id, run_id) -> None:
    st = _store()
    if "fused_run_ids" in (st.get_case(case_id) or {}):
        st._mutate_list_field(case_id, "fused_run_ids",
                              lambda v: [x for x in (v if isinstance(v, list) else []) if x != run_id])


def set_run(case_id, file_id, run_id) -> None:
    """The run that holds this file's rows, after the file was read again."""
    _store()._mutate_list_field(case_id, "case_files", lambda v: [
        {**x, "run_id": run_id} if isinstance(x, dict) and x.get("id") == file_id else x for x in (v if isinstance(v, list) else [])])


def _drop_log_run(case_id, run_id) -> None:
    """The log data's attachment was deleted: its parsed rows and run go too."""
    from services.file_storage_service import delete_workflow
    from services.workflow_service import get_automation_run
    from . import external_logs
    old = ((get_automation_run(run_id, with_logs=False) or {}).get("details") or {}).get("replaces")
    if old and get_automation_run(old, with_logs=False):   # deleted while Intact read the file again
        _drop_log_run(case_id, old)
    try:
        delete_workflow(run_id)
    except Exception as e:                                 # noqa: BLE001
        print(f"[CASE-FILES] log run {run_id} not deleted: {e}", flush=True)
    shutil.rmtree(external_logs.downloads_dir(run_id), ignore_errors=True)
    _forget_fused(case_id, run_id)


def delete_case_files(case_id) -> None:
    """The case itself was deleted: its evidence goes with it."""
    shutil.rmtree(_dir(case_id), ignore_errors=True)


_SECTION = "## Evidence attached to this case"
_FOOTER = re.compile(r"\n\n---\n_(?:Deterministic report|Narrative by live LLM)[\s\S]*$")


def included(d) -> bool:
    """The case's one switch (Analysis tab): evidence goes into the report only
    when it is on (never to the AI). Off by default; old cases have no switch = off."""
    return bool(isinstance(d, dict) and d.get("include_evidence") is True)


def with_evidence(md, d) -> str:
    """The report with its evidence section — built here, not by the model, so the
    AI report and the offline template report both carry it — when the case's
    switch is on; without it the section is removed. Pictures go in as
    ![name](evidence:<id>) and are resolved per output (resolve_pictures).
    Idempotent: an existing section is replaced, never repeated; placed before
    the report's closing footer."""
    md = str(md or "")
    i = md.find("\n" + _SECTION)
    if i < 0 and md.startswith(_SECTION):
        i = 0
    if i >= 0:
        j = md.find("\n## ", i + len(_SECTION) + 1)
        f = _FOOTER.search(md, i)
        end = min(x for x in (j, f.start() if f else -1, len(md)) if x >= 0)
        md = md[:i] + md[end:]
    # Evidence only: log imports and incident notes are data the analysis read --
    # their own section (with_data_sources), always in, never pictures.
    items = [x for x in listing(d) if not x["data_type"]] if included(d) else []
    if not items or not md.strip():
        return md
    items.sort(key=lambda x: (not x["finding_id"], x["host"], x["time"], x["name"]))
    out = [_SECTION, "", f"_{len(items)} item(s); the SHA-256 of each file was recorded when it was added._", ""]
    for x in items:
        where = " · ".join(v for v in (x["host"], x["time"]) if v)
        head = f"- **{x['name']}**" + (f" — {where}" if where else "")
        if x["finding_title"]:
            more = len(x.get("links") or []) - 1
            head += f" · supports: {x['finding_title']}" + (f" and {more} more event(s)" if more > 0 else "")
        elif x["source"] != "other" or x["source_other"]:
            head += f" · from {x['source_other'] or _SOURCE_LABEL.get(x['source'], x['source'])}"
        out.append(head)
        out.append(f"    - {x['file_name']} · SHA-256 `{x['sha256']}`" + (f" · {x['description']}" if x["description"] else ""))
        if x["kind"] == "image":
            out += ["", f"![{x['name'].replace(']', ')')}](evidence:{x['id']})", ""]
    block = "\n".join(out) + "\n"
    f = _FOOTER.search(md)
    if f:
        return md[:f.start()].rstrip() + "\n\n" + block + md[f.start():]
    return md.rstrip() + "\n\n" + block


_DATA_SECTION = "## External data"
_DATA_SECTION_OLD = ("## Data sources",)          # the heading's first name (2026-10-15)
_KIND_LABEL = {"impact": "Impact", "customer_action": "What the customer did", "observation": "What they saw",
               "timeline": "When", "suspicion": "What they suspect"}


def with_data_sources(md, d, facts=None) -> str:
    """The report's "External data" section: every log import and incident-notes
    file the analysis read (switched in), and what the customer reported, marked
    as not verified. Built here, not by the model; idempotent like with_evidence."""
    from .external_logs import DATA_TYPES, NOTES
    md = str(md or "")
    for head in (_DATA_SECTION,) + _DATA_SECTION_OLD:
        i = md.find("\n" + head + "\n")
        if i < 0 and md.startswith(head + "\n"):
            i = 0
        if i >= 0:
            j = md.find("\n## ", i + len(head) + 1)
            f = _FOOTER.search(md, i)
            end = min(x for x in (j, f.start() if f else -1, len(md)) if x >= 0)
            md = md[:i] + md[end:]
    items = [x for x in with_log_status(listing(d)) if x["data_type"] and x["ai"]]
    if not items or not md.strip():
        return md
    out = [_DATA_SECTION, "", f"_{len(items)} file(s) read into the analysis; the SHA-256 of each was recorded "
                              f"when it was added._", ""]
    for x in items:
        L = x.get("log") or {}
        dt = L.get("data_type") or x["data_type"]
        if dt == NOTES:
            what = (f"{L.get('facts') or 0} fact(s) from {L.get('lines') or 0} line(s)"
                    if L.get("status") == "completed" else L.get("status") or "not read")
        elif dt == VELOCIRAPTOR:
            what = (f"{L.get('rows') or 0:,} row(s) from {L.get('artifact_count') or 0} artifact(s), "
                    f"imported into Velociraptor" if L.get("status") == "completed" else L.get("status") or "not read")
        else:
            what = (f"{L.get('rows') or 0:,} row(s), {L.get('alerts') or 0:,} detection(s)"
                    if L.get("status") == "completed" else L.get("status") or "not read")
        label = "Velociraptor offline collection" if dt == VELOCIRAPTOR else DATA_TYPES.get(dt, "Log data")
        out.append(f"- **{x['name']}** — {label} · {what}")
        out.append(f"    - {x['file_name']} · SHA-256 `{x['sha256']}`" + (f" · {x['description']}" if x["description"] else ""))
    if facts:
        out += ["", "### Reported by the customer (not verified)", "",
                "_What the customer said (their chat, interview notes or e-mails), condensed into facts; each is "
                "tied to the line it came from. Context for the findings above, not evidence._", ""]
        for kind, label in _KIND_LABEL.items():
            fs = [f for f in facts if f.get("kind") == kind]
            if not fs:
                continue
            out.append(f"**{label}**")
            for f in fs:
                where = " · ".join(v for v in (f.get("when"), f.get("host"), f.get("user"), f.get("ip")) if v)
                out.append(f"- {f['what']}" + (f" — {where}" if where else "") + f" _({f.get('source', 'notes')})_")
            out.append("")
    block = "\n".join(out).rstrip() + "\n"
    k = md.find("\n" + _SECTION)                    # before the evidence section, else before the footer
    if k >= 0:
        return md[:k].rstrip() + "\n\n" + block + md[k:]
    f = _FOOTER.search(md)
    if f:
        return md[:f.start()].rstrip() + "\n\n" + block + md[f.start():]
    return md.rstrip() + "\n\n" + block


_PIC = re.compile(r"!\[([^\]]*)\]\(evidence:([0-9a-f]{12})\)")
EMBED_CAP = 10 * 1024 * 1024
_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
         ".bmp": "image/bmp", ".webp": "image/webp", ".tif": "image/tiff", ".tiff": "image/tiff"}


def picture_mime(file_name) -> str | None:
    return _MIME.get(os.path.splitext(str(file_name or "").lower())[1])


def resolve_pictures(md, case_id, d, mode) -> str:
    """Turn ![name](evidence:<id>) into what each output can show:
      "url"   — the appliance URL (the Analysis tab);
      "embed" — a data: URL (PDF and HTML, which fetch nothing), capped;
      "name"  — the file name (Markdown, which cannot carry the picture)."""
    import base64
    items = {x["id"]: x for x in listing(d)}

    def _one(m):
        alt, fid = m.group(1), m.group(2)
        x = items.get(fid)
        if not x:
            return f"_(picture removed: {alt})_"
        if mode == "url":
            return f"![{alt}](/api/cases/{case_id}/files/{fid}?inline=1)"
        if mode == "embed":
            p, mime = path_of(case_id, fid), picture_mime(x["file_name"])
            if not p or not mime:
                return f"_(picture not available: {x['file_name']})_"
            if os.path.getsize(p) > EMBED_CAP:
                return f"_(picture not embedded — larger than {EMBED_CAP // (1024 * 1024)} MB: {x['file_name']})_"
            with open(p, "rb") as fh:
                return f"![{alt}](data:{mime};base64,{base64.b64encode(fh.read()).decode()})"
        return f"_(picture: {x['file_name']})_"

    return _PIC.sub(_one, str(md or ""))


def pictures_by_finding(case_id, d, finding_ids=None, per_row=3) -> dict:
    """{finding id: [{name, src}]}: the evidence PICTURES linked to each row, embedded as
    data: URLs like the report's (EMBED_CAP each) -- for a page that fetches nothing (the
    questionnaire sent to the organisation). Only the rows asked about, at most per_row."""
    import base64
    want = set(finding_ids) if finding_ids is not None else None
    out: dict = {}
    for x in listing(d):
        if x["data_type"] or x["kind"] != "image":
            continue
        rows = [ln["finding_id"] for ln in x.get("links") or [] if want is None or ln["finding_id"] in want]
        rows = [r for r in rows if len(out.get(r, [])) < per_row]
        if not rows:
            continue
        p, mime = path_of(case_id, x["id"]), picture_mime(x["file_name"])
        if not p or not mime or os.path.getsize(p) > EMBED_CAP:
            continue
        with open(p, "rb") as fh:
            pic = {"name": x["name"], "src": f"data:{mime};base64,{base64.b64encode(fh.read()).decode()}"}
        for r in rows:
            out.setdefault(r, []).append(pic)
    return out


def per_finding(d) -> dict:
    """{finding id: how many evidence items are linked to it} — for the Timeline."""
    out: dict = {}
    for f in listing(d):
        for ln in f.get("links") or []:
            out[ln["finding_id"]] = out.get(ln["finding_id"], 0) + 1
    return out


def _unlink(p) -> None:
    try:
        os.remove(p)
    except OSError:
        pass
