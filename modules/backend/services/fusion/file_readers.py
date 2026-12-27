"""Any file added to External data -> rows, with no model.

A log is read by external_logs. This module opens everything else: an archive member by
member (archives inside it too), Windows and Linux artifacts, databases, network
captures, e-mail, documents, programs. A type nobody wrote a reader for still gives its
hashes and its readable text, so no file is a dead end: chat finds it, and its hashes,
addresses and accounts are the same nodes the rest of the case uses.

`parts()` yields one Part per file. A Part is text (external_logs.pieces reads it) or
sets of rows, and says whether the detection rules may judge it: a program that carries
the word "mimikatz" is not somebody running it, so inventories and extracted text are
`quiet` -- searchable, joined to the case, never an alert.

The Windows formats are parsed by the Velociraptor program the server already has for
its offline collectors, run on the one file as a separate process, and the other readers run
in a helper process (Helper): a hostile file can crash or fill those, not the backend. No
file is ever executed.
"""
from __future__ import annotations

import bz2
import contextlib
import email
import email.policy
import gzip
import hashlib
import html
import itertools
import json
import lzma
import os
import plistlib
import re
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tarfile
import threading
import zipfile
import zlib
from datetime import datetime, timedelta, timezone

BATCH = 20_000                 # rows handed over at once, or this much text in them
BATCH_CHARS = 32 << 20
MAX_DEPTH = 4                  # an archive in an archive in ...
MAX_MEMBERS = 50_000
MAX_STRINGS = 200_000          # readable strings kept per binary file
MAX_FLOWS = 500_000            # connections kept per network capture
MAX_CELL = 8_000


class Unreadable(ValueError):
    """The file cannot be opened: the text says what to do."""


class Damaged(Unreadable):
    """The reader could not take the file; its readable text is still kept."""


class Part:
    """One file. `sets` is an iterator of (set name, row): the rows of one set share
    their columns (a database's tables, a capture's protocols)."""

    def __init__(self, name, kind, path=None, sets=None, quiet=False, depth=0, note=""):
        self.name, self.kind, self.path, self.sets = name, kind, path, sets
        self.quiet, self.depth, self.note = quiet, depth, note

    def batches(self):
        """(set name, rows) with at most BATCH rows, one set at a time."""
        for name, group in itertools.groupby(self.sets, key=lambda x: x[0]):
            rows = (r for _, r in group)
            chunk, size = [], 0
            for r in rows:
                chunk.append(r)
                size += _size(r)
                if len(chunk) == BATCH or size > BATCH_CHARS:
                    yield name, chunk
                    chunk, size = [], 0
            if chunk:
                yield name, chunk


def _size(row) -> int:
    return sum(len(v) for v in row.values() if isinstance(v, str)) if isinstance(row, dict) else 0


# -- helpers ----------------------------------------------------------------------
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_WIN = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _iso(dt) -> str | None:
    if dt and not dt.tzinfo:                               # "-0000": the zone is not known
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") if dt else None


def _filetime(v) -> str | None:
    try:
        return _iso(_WIN + timedelta(microseconds=v // 10)) if 116444736000000000 < v < 160000000000000000 else None
    except (TypeError, OverflowError):
        return None


def _unix(v) -> str | None:
    try:
        return _iso(_EPOCH + timedelta(seconds=float(v))) if 3e8 < float(v) < 4.1e9 else None
    except (TypeError, ValueError, OverflowError):
        return None


_TIME_NAME = re.compile(r"time|date|visited|expires|creat|modif|access|last_|when|stamp|_at$", re.I)


def _db_time(col, v):
    """A number in a time column, in the epochs databases use; None when it is not one."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not _TIME_NAME.search(col):
        return None
    if 1.29e16 < v < 1.4e16:                               # Chrome: microseconds since 1601
        return _iso(_WIN + timedelta(microseconds=int(v)))
    if 1.16e17 < v < 1.6e17:
        return _filetime(int(v))
    for div, lo, hi in ((1, 9e8, 4e9), (1e3, 9e11, 4e12), (1e6, 9e14, 4e15), (1e9, 9e17, 4e18)):
        if lo < v < hi:
            return _unix(v / div)
    if col.upper().startswith("Z") and 1e8 < v < 9e8:      # Apple: seconds since 2001
        return _unix(v + 978307200)
    return None


def _cell(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        t = b[:MAX_CELL].decode("utf-8", "replace")
        return t if b and t.isprintable() else f"({len(b):,} bytes) {b[:64].hex()}"
    if isinstance(v, str):
        return v[:MAX_CELL]
    return v


def hashes(path) -> dict:
    hs = [hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256()]
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            for h in hs:
                h.update(b)
    return dict(zip(("md5", "sha1", "sha256"), (h.hexdigest() for h in hs)))


def ends(path) -> tuple[bytes, bytes]:
    """The start of a file and, for a zip, its end: what file_types.identify reads."""
    with open(path, "rb") as f:
        head = f.read(1 << 16)
        if head[:4] != b"PK\x03\x04":
            return head, b""
        f.seek(max(0, os.path.getsize(path) - (1 << 18)))
        return head, f.read()


# -- the Velociraptor program ------------------------------------------------------
def _velo_bin() -> str:
    from services.offline_collector.constants import get_velo_client_path
    p = os.getenv("INTACT_VELO_BIN") or get_velo_client_path("linux")
    if not p or not os.path.isfile(p):
        raise Unreadable("the Velociraptor program that reads this type is not on the Intact server")
    return p


def _velo(vql, path, limit_s=6 * 3600, **env):
    """Rows of one VQL query over one file, as they come. The path, and any name read from
    the file, is a variable of the query, never part of its text."""
    p = subprocess.Popen(
        # The helper process has a memory limit that this program cannot start under.
        ["sh", "-c", 'ulimit -S -v unlimited; exec "$@"', "sh", "nice", "-n", "10", _velo_bin(), "query", "--nobanner", "--format", "jsonl",
         *(x for k, v in {"F": path, **env}.items() for x in ("--env", f"{k}={v}")), vql],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, cwd="/tmp",
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp", "GOMEMLIMIT": "1000MiB", "GOMAXPROCS": "2"})
    err: list = []
    drain = threading.Thread(target=lambda: err.extend(p.stderr.read(1 << 16).decode("utf-8", "replace").splitlines()
                                                       or []) or p.stderr.read(), daemon=True)
    drain.start()
    timer = threading.Timer(limit_s, p.kill)
    timer.start()
    n = 0
    try:
        for line in p.stdout:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict):
                n += 1
                yield r
        code = p.wait()
        drain.join(5)
        # A column that one row does not have is no damage, but the program ends with an error for it.
        bad = [x for x in err if ("ERROR" in x or "rror:" in x) and "Symbol " not in x]
        if bad and (code or not n) or code and not err or code < 0:       # below 0: something stopped it
            why = next(iter(bad), "") or f"exit code {code}"
            raise Damaged(f"the file is damaged or not complete ({re.sub(r'^.*?(ERROR|rror): *', '', why)[:200]})")
    finally:
        timer.cancel()
        if p.poll() is None:
            p.kill()
            p.wait()
        p.stdout.close()
        p.stderr.close()


# -- the helper process ---------------------------------------------------------------
# The files are evidence from an attacked machine. A small one can hold gigabytes, or text that
# a pattern needs days for, and inside the backend that stops Intact for everybody. The readers
# written in Python therefore run in a process of their own, with a limit on memory and time.
HELPER_MEMORY = 2 << 30
HELPER_WAIT = 600                                          # seconds without a new row
HELPER_ROWS = 2_000_000                                    # a damaged database repeats its pages without end
HELPER_CHARS = 2 << 30          # a 64 KB database can make 5 GB of text


def _serve():
    """The helper's side: one JSON line in for each file, lines of rows out."""
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (HELPER_MEMORY, resource.getrlimit(resource.RLIMIT_AS)[1]))
    out = os.fdopen(os.dup(1), "w")
    os.dup2(2, 1)                                          # what a library prints is no row

    with contextlib.suppress(OSError), open("/proc/self/oom_score_adj", "w") as f:
        f.write("900")                                     # when the memory ends, this process goes, not the backend
    rows, size = [], 0

    def say(**x):
        out.write(json.dumps(x, default=str) + "\n")
        out.flush()

    def send():
        nonlocal rows, size
        if rows:
            say(rows=rows)
            rows, size = [], 0
    for line in sys.stdin:
        what, path, name = json.loads(line)
        try:
            for key, row in (_attachments if what == "attachments" else READERS[what][0])(path, name):
                rows.append((key, row))
                size += _size(row)
                if len(rows) == 500 or size > 4 << 20:
                    send()
            send()
            say(end=True)
        except MemoryError:
            with contextlib.suppress(MemoryError):
                send()
            os._exit(1)                                    # what is left of the memory is not known
        except Exception as e:                             # noqa: BLE001 -- the caller decides
            send()                                         # what was read before the damage counts
            known = isinstance(e, ValueError) and str(e)
            say(error=type(e).__name__, text=str(e)[:300] if known else
                f"the file is damaged or not complete ({type(e).__name__})")


def python_of(module) -> list:
    """The command of a process that runs `module`._serve(), at low priority."""
    # Only the files it needs: importing `services` itself opens the backend's database.
    start = ("import sys, types\nfor n, d in (('services', '/..'), ('services.fusion', ''), ('services.aws', '/../aws')):\n"
             "    m = sys.modules[n] = types.ModuleType(n); m.__path__ = [sys.argv[1] + d]\n"
             f"from services.fusion import {module}\n{module}._serve()")
    return ["nice", "-n", "10", sys.executable, "-c", start, os.path.dirname(os.path.abspath(__file__))]


class Helper:
    """The backend's side. It starts with the first file, and again after a file that stopped it."""
    p = None

    def rows(self, what, path, name):
        if not self.p:
            try:
                velo = _velo_bin()
            except Unreadable:
                velo = ""
            self.p = subprocess.Popen(python_of("file_readers"), stdin=subprocess.PIPE, start_new_session=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                      env={**os.environ, "INTACT_VELO_BIN": velo})
        n, size, done = 0, 0, False
        try:
            self.p.stdin.write(json.dumps([what, path, name]) + "\n")
            self.p.stdin.flush()
            while True:
                timer = threading.Timer(HELPER_WAIT, self.p.kill)
                timer.start()
                try:
                    line = self.p.stdout.readline()
                finally:
                    timer.cancel()
                if not line.endswith("\n"):
                    raise Damaged("the file needs too much memory or time to read. Intact stopped its reader")
                m = json.loads(line)
                if "rows" not in m:
                    done = True
                    if "error" in m:
                        raise {"Damaged": Damaged, "Unreadable": Unreadable}.get(m["error"], ValueError)(m["text"])
                    return
                for key, row in m["rows"]:
                    yield key, row
                n += len(m["rows"])
                size += len(line)
                if n >= HELPER_ROWS or size >= HELPER_CHARS:
                    raise Unreadable(f"it holds more than {HELPER_ROWS:,} rows or {HELPER_CHARS >> 30} GB of text: Intact read the first ones only")
        except BrokenPipeError:
            raise Damaged("the reader of this file stopped") from None
        finally:
            if not done:
                self.close()

    def close(self):
        p, self.p = self.p, None
        if p:
            with contextlib.suppress(ProcessLookupError):  # with the program that it started, if any
                os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            p.stdout.close()
            with contextlib.suppress(OSError):
                p.stdin.close()


# -- Windows ------------------------------------------------------------------------
def _no_events(path) -> bool:
    """An event log with one empty chunk: most of a machine's 200 to 400 logs, and each start
    of the program takes half a second."""
    with open(path, "rb") as f:
        head = f.read(4096 + 32)
    return os.path.getsize(path) <= 69632 and head[4096:4104] == b"ElfChnk\0" and head[4120:4128] == b"\xff" * 8


def _evtx(path, name):
    """The shape the Sigma rules and the log reader know: Channel, EventID and the
    event's own fields side by side."""
    if _no_events(path):
        return
    for r in _velo("SELECT System, get(member='EventData') AS EventData, get(member='UserData') AS UserData "
                   "FROM parse_evtx(filename=F)", path):
        s = r.get("System") or {}
        eid = s.get("EventID")
        row = {"TimeCreated": _unix((s.get("TimeCreated") or {}).get("SystemTime")), "Computer": s.get("Computer"),
               "Channel": s.get("Channel"), "EventID": eid.get("Value") if isinstance(eid, dict) else eid,
               "Provider_Name": (s.get("Provider") or {}).get("Name"), "EventRecordID": s.get("EventRecordID")}
        d = r.get("EventData") or {}
        if not d and isinstance(r.get("UserData"), dict):
            d = next((v for v in r["UserData"].values() if isinstance(v, dict)), r["UserData"])
        for k, v in (d if isinstance(d, dict) else {"Data": d}).items():
            # Joined, not as JSON: that doubles each backslash, and a rule on a path never matched.
            if isinstance(v, list) and not any(isinstance(x, (dict, list)) for x in v):
                v = ", ".join(str(x) for x in v)
            row.setdefault(k, json.dumps(v, default=str) if isinstance(v, (dict, list)) else v)
        yield "events", row


# Registry values that start a program, or load one into others.
_AUTO_VALUES = re.compile(
    r"\\(?:CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once|OnceEx|Services)?(?:\\\d+)?\\[^\\]*"
    r"|Winlogon\\(?:Shell|Userinit|Taskman)|Image File Execution Options\\[^\\]+\\Debugger"
    r"|SilentProcessExit\\[^\\]+\\MonitorProcess|CurrentVersion\\Windows\\(?:AppInit_DLLs|Load|Run)"
    r"|Services\\[^\\]+\\(?:ImagePath|Parameters\\ServiceDll)|Installed Components\\[^\\]+\\StubPath"
    r"|Command Processor\\AutoRun|Environment\\UserInitMprLogonScript)$", re.I)


def computer_name(path, name) -> str | None:
    """The machine that a SYSTEM registry file belongs to."""
    if "SYSTEM" not in os.path.basename(name).upper():
        return None
    try:
        return next((str(r["V"]) for r in _velo(
            "SELECT Data.value AS V FROM glob(globs='/*/Control/ComputerName/ComputerName/ComputerName', "
            "accessor='raw_reg', root=pathspec(DelegateAccessor='file', DelegatePath=F))", path) if r.get("V")), None)
    except (Unreadable, Damaged):                          # its own reader says why
        return None


def _registry(path, name):
    for r in _velo("SELECT OSPath.Components AS C, Data.type AS T, Data.value AS V, Mtime FROM glob(globs='/**', "
                   "accessor='raw_reg', root=pathspec(DelegateAccessor='file', DelegatePath=F)) WHERE NOT IsDir", path):
        c = [str(x) for x in r.get("C") or []]
        if c:
            row = {"key_modified": r.get("Mtime"), "registry_key": "\\".join(c[:-1]), "value_name": c[-1],
                   "value_type": r.get("T"), "value_data": _cell(r.get("V"))}
            yield "values", row
            if len(str(row["value_data"] or "")) > 3 and _AUTO_VALUES.search("\\" + "\\".join(c)):
                yield "autostart", {"key_modified": row["key_modified"], "autostart": " ".join(str(row["value_data"]).split()),
                                    "started_by": f"{row['registry_key']}\\{c[-1]}"}


def _prefetch(path, name):
    for r in _velo("SELECT * FROM prefetch(filename=F)", path):
        exe, used = str(r.get("Executable") or r.get("Binary") or ""), [str(x) for x in r.get("FilesAccessed") or []]
        base = {"process": exe, "file_path": next((x for x in used if x.upper().endswith("\\" + exe.upper())), None),
                "run_count": r.get("RunCount"), "prefetch_hash": r.get("Hash"), "files_loaded": ", ".join(used)[:MAX_CELL]}
        for t in r.get("LastRunTimes") or [None]:
            yield "runs", {"time": t, **base}


def _mft_records(f, size):
    """(number, record) of a file table, with each sector's last two bytes put back."""
    no = -1
    while len(rec := f.read(size)) == size:
        no += 1
        if rec[:4] != b"FILE":
            continue
        at, n = struct.unpack_from("<HH", rec, 4)
        if not 0x28 <= at <= size - 2 * n or n < 2:
            continue
        rec = bytearray(rec)
        for k in range(1, n):
            rec[k * 512 - 2:k * 512] = rec[at + 2 * k:at + 2 * k + 2]
        if len(rec) == size:
            yield no, bytes(rec)


def _mft_attrs(rec):
    """(type, stream name, content or None, full size) of each attribute in one record."""
    at = struct.unpack_from("<H", rec, 20)[0]
    while at + 24 <= len(rec):
        kind, length, far, n, name_at = struct.unpack_from("<IIBBH", rec, at)
        if kind == 0xFFFFFFFF or length < 24 or at + length > len(rec):
            return
        name = rec[at + name_at:at + name_at + 2 * n].decode("utf-16-le", "replace")
        if far:
            yield kind, name, None, struct.unpack_from("<Q", rec, at + 48)[0] if length >= 56 else 0
        else:
            size, off = struct.unpack_from("<IH", rec, at + 16)
            yield kind, name, rec[at + off:at + min(off + size, length)], size
        at += length


def _mft_name(rec):
    """(folder's record number, name, created) from the record's long name."""
    best = None
    for kind, _, data, _ in _mft_attrs(rec):
        if kind == 0x30 and data and len(data) >= 66:
            name = data[66:66 + 2 * data[64]].decode("utf-16-le", "replace")
            if best is None or data[65] != 2:              # 2: the short DOS name
                best = (int.from_bytes(data[:6], "little"), name, struct.unpack_from("<Q", data, 8)[0])
    return best


def _mft(path, name):
    """The NTFS file table: each file with its times, also a deleted one. Read here: the
    Velociraptor program gave no rows for a table of a small volume."""
    with open(path, "rb") as f:
        size = struct.unpack_from("<I", f.read(48).ljust(48, b"\0"), 28)[0]
        size = size if size in (1024, 2048, 4096) else 1024
        f.seek(0)
        folders = {}
        for no, rec in _mft_records(f, size):
            if rec[22] & 2:
                got = _mft_name(rec)
                if got:
                    folders[no] = got[:2]
        whole = {5: ""}

        def folder(no):
            up = []
            while no not in whole and no in folders and len(up) < 128:
                up.append(no)
                no = folders[no][0]
            base = whole.get(no, "<unknown>")
            for k in reversed(up):
                base = whole[k] = f"{base}\\{folders[k][1]}"
            return base
        f.seek(0)
        for no, rec in _mft_records(f, size):
            got = _mft_name(rec)
            if not got:                                    # a continuation of another record
                continue
            row = {"file_path": f"{folder(got[0])}\\{got[1]}" if no != 5 else "\\", "size": None,
                   "directory": bool(rec[22] & 2), "in_use": bool(rec[22] & 1), "entry": no,
                   "created_in_name": _filetime(got[2])}
            streams = []
            for kind, stream, data, n in _mft_attrs(rec):
                if kind == 0x10 and data and len(data) >= 32:
                    c, m, r = struct.unpack_from("<QQQ", data)
                    row.update(modified_time=_filetime(m), created_time=_filetime(c), record_changed=_filetime(r),
                               time_earlier_than_name_time=c < got[2])
                elif kind == 0x80 and not stream:
                    row["size"] = n
                elif kind == 0x80:
                    streams.append(stream)
                    if stream == "Zone.Identifier" and data:
                        text = data.decode("utf-8", "replace")
                        row.update({k: m[1].strip() for k, m in (
                            ("downloaded_from", re.search(r"HostUrl=(\S+)", text)),
                            ("download_page", re.search(r"ReferrerUrl=(\S+)", text))) if m})
            if streams:
                row["streams"] = ", ".join(streams)
            yield "files", row


_USN_WHY = ((0x1, "data overwritten"), (0x2, "data added"), (0x4, "data cut"), (0x100, "created"), (0x200, "deleted"),
            (0x800, "security changed"), (0x1000, "renamed from"), (0x2000, "renamed to"), (0x8000, "attributes changed"),
            (0x200000, "stream changed"))


def _usn(path, name):
    """$UsnJrnl:$J, records of version 2 and 3. The start is often a hole of zeros."""
    with open(path, "rb") as f:
        size, pos = os.path.getsize(path), 0
        while pos < size:
            f.seek(pos)
            buf = f.read(4 << 20)
            i = 0
            while i + 60 <= len(buf):
                ln, major = struct.unpack_from("<IH", buf, i)
                if ln < 60 or ln > 4096 or ln % 8 or major not in (2, 3):
                    j = i + 8
                    if not any(buf[i:i + 4096]):            # a hole: skip it a page at a time
                        j = i + 4096
                    i = j
                    continue
                if i + ln > len(buf):
                    break
                o = i + (8 if major == 2 else 24)
                fw = 8 if major == 2 else 16
                ent = struct.unpack_from("<Q", buf, i + 8)[0] & 0xFFFFFFFFFFFF
                par = struct.unpack_from("<Q", buf, i + 8 + fw)[0] & 0xFFFFFFFFFFFF
                _, ts, why = struct.unpack_from("<QQI", buf, i + 8 + 2 * fw)
                nl, no = struct.unpack_from("<HH", buf, i + 8 + 2 * fw + 32)
                t = _filetime(ts)
                if t and no + nl <= ln:
                    yield "changes", {"time": t, "file_name": buf[i + no:i + no + nl].decode("utf-16-le", "replace"),
                                      "change": ", ".join(w for b, w in _USN_WHY if why & b) or hex(why),
                                      "entry": ent, "parent_entry": par}
                i += ln
            if len(buf) < 4 << 20:
                return
            pos += max(8, min(i, len(buf)) // 8 * 8)


def _recycled(path, name):
    with open(path, "rb") as f:
        b = f.read(4096)
    ver, size, ft = struct.unpack_from("<QQQ", b)
    raw = b[28:] if ver == 2 else b[24:]
    yield "deleted", {"deleted_time": _filetime(ft), "file_path": raw.decode("utf-16-le", "replace").split("\0")[0],
                      "size": size, "recycle_bin_name": os.path.basename(name)}


def _lnk(path, name):
    """MS-SHLLINK: target, arguments, times and the machine that made the shortcut."""
    with open(path, "rb") as f:
        b = f.read(4 << 20)
    flags, attrs, c, a, m, size = struct.unpack_from("<IIQQQI", b, 20)
    row = {"target_modified": _filetime(m), "target_created": _filetime(c), "target_accessed": _filetime(a),
           "target_size": size, "shortcut": os.path.basename(name)}
    p = 76
    if flags & 1:
        p += 2 + struct.unpack_from("<H", b, p)[0]
    if flags & 2 and p + 28 <= len(b):
        n, hdr, lf, _vol, base, net, suffix = struct.unpack_from("<7I", b, p)

        def z(o):
            return b[p + o:b.find(b"\0", p + o)].decode("cp1252", "replace") if 0 < o < n else ""
        if lf & 1:
            row["target"] = z(base) + z(suffix)
        if lf & 2 and 0 < net < n:
            row["share"] = z(net + struct.unpack_from("<I", b, p + net + 8)[0])
            row.setdefault("target", row["share"] + "\\" + z(suffix))
        p += n
    for bit, key in ((4, "description"), (8, "relative_path"), (16, "working_dir"), (32, "arguments"), (64, "icon")):
        if flags & bit and p + 2 <= len(b):
            n = struct.unpack_from("<H", b, p)[0] * (2 if flags & 128 else 1)
            row[key] = b[p + 2:p + 2 + n].decode("utf-16-le" if flags & 128 else "cp1252", "replace")[:MAX_CELL]
            p += 2 + n
    i = b.find(b"\x03\x00\x00\xa0", p)                    # the tracker block: where it was made
    if i > 0:
        row["made_on"] = b[i + 12:i + 28].split(b"\0")[0].decode("ascii", "replace")
    tgt = row.get("target") or row.get("relative_path") or ""
    if row.get("arguments", "").strip() and re.search(r"\.(exe|com|scr|pif|cmd|bat|msc|cpl)$", tgt, re.I):
        # What a double click runs, in the names the process rules read. A shortcut with no
        # arguments runs nothing special: a rule on "notepad with no arguments" fired on it.
        row.update(Image=tgt, CommandLine=f'"{tgt}" {row["arguments"]}')
    yield "shortcut", row


def _ese(path, name):
    tables = []
    for r in _velo("SELECT Table FROM parse_ese_catalog(file=F) GROUP BY Table", path):
        t = str(r.get("Table") or "")
        if t and not t.startswith("MSys"):
            tables.append(t)
    if "datatable" in tables and "sd_table" in tables:
        raise Unreadable("Active Directory database (ntds.dit): Intact does not read it, because it holds "
                         "the password hashes of the domain")
    names = {}
    if "SruDbIdMapTable" in tables:                        # SRUM: the numbers stand for programs and users
        for r in _velo("SELECT IdIndex, srum_lookup_id(file=F, id=IdIndex) AS Name FROM parse_ese(file=F, "
                       "table='SruDbIdMapTable')", path):
            names[r.get("IdIndex")] = r.get("Name")
    for t in tables:
        for r in _velo("SELECT * FROM parse_ese(file=F, table=T)", path, T=t):
            row = {k: _cell(v) if not isinstance(v, (dict, list)) else json.dumps(v)[:MAX_CELL] for k, v in r.items()}
            for k in ("AppId", "UserId"):
                if row.get(k) in names:
                    row[k] = names[row[k]]
            for k, v in list(row.items()):
                row[k] = _db_time(k, v) or v
            yield t, row


def _pst(path, name):
    for r in _velo("SELECT * FROM parse_pst(filename=F)", path):
        yield "messages", {k: _cell(v) if not isinstance(v, (dict, list)) else json.dumps(v, default=str)[:MAX_CELL]
                           for k, v in r.items()}


# -- Linux and macOS -----------------------------------------------------------------
def _journal(path, name):
    for r in _velo("SELECT * FROM parse_journald(filename=F)", path):
        s, d = r.get("System") or {}, r.get("EventData") or {}
        yield "journal", {"timestamp": _iso_any(s.get("Timestamp") or r.get("Timestamp")), "hostname": d.get("_HOSTNAME"),
                          "program": d.get("SYSLOG_IDENTIFIER") or d.get("_COMM"), "pid": d.get("_PID"),
                          "message": _cell(d.get("MESSAGE")),
                          **{k: _cell(v) for k, v in d.items() if k in ("_EXE", "_CMDLINE", "_UID", "_SYSTEMD_UNIT")}}


def _iso_any(v):
    return _unix(v) if isinstance(v, (int, float)) else v


_UT = {1: "run level", 2: "boot", 5: "init", 6: "login prompt", 7: "logon", 8: "logoff"}


def _utmp(path, name):
    bad = os.path.basename(name).lower().startswith("btmp")
    with open(path, "rb") as f:
        while len(b := f.read(384)) == 384:
            typ, pid, line, _id, user, host = struct.unpack_from("<i i 32s 4s 32s 256s", b)
            sec = struct.unpack_from("<i", b, 340)[0]
            ip = b[348:364]
            if typ not in _UT:
                continue

            def s(x):
                return x.split(b"\0")[0].decode("utf-8", "replace")
            yield "logons", {"time": _unix(sec), "action": "failed logon" if bad else _UT[typ], "user": s(user) or None,
                             "terminal": s(line), "came_from": s(host),
                             "src_ip": ".".join(map(str, ip[:4])) if any(ip[:4]) and not any(ip[4:]) else None, "pid": pid}


def _plist(path, name):
    from . import external_logs
    with open(path, "rb") as f:
        o = plistlib.load(f)
    for x in o if isinstance(o, list) else [o]:
        run = x.get("ProgramArguments") or x.get("Program") if isinstance(x, dict) else None
        if run:                                            # a macOS launch agent or daemon
            yield "autostart", {"autostart": " ".join(map(str, run)) if isinstance(run, list) else str(run),
                                "started_by": str(x.get("Label") or name)}
        yield "settings", {k: _cell(v) for k, v in external_logs._flat(x if isinstance(x, dict) else {"value": x}).items()}


# -- databases and tables -------------------------------------------------------------
def _sqlite(path, name):
    """Every table, read-only, with no write-ahead file and no trust in the schema."""
    db = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, check_same_thread=False)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.text_factory = lambda b: b.decode("utf-8", "replace")
        tables = [t for (t, sql) in db.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")
                  if not t.startswith("sqlite_") and "VIRTUAL TABLE" not in str(sql).upper()]
        for t in tables:
            cur = db.execute('SELECT * FROM "%s"' % t.replace('"', '""'))
            cols = [c[0] for c in cur.description]
            for r in cur:
                yield t, {c: _db_time(c, v) or _cell(v) for c, v in zip(cols, r) if v is not None}
    except sqlite3.DatabaseError as e:
        raise Damaged(f"the database is damaged or encrypted ({e})") from None
    finally:
        db.close()


def _sheet(title) -> str:
    return f"{title} (sheet)" if title in QUIET_SETS else title


def _table(rows):
    """Lists of cells -> dicts, with the first row that looks like names as the header."""
    rows = [[("" if c is None else str(c))[:MAX_CELL] for c in r] for r in rows]
    rows = [r for r in rows if any(c.strip() for c in r)]
    if not rows:
        return
    width = max(map(len, rows))
    at = next((i for i, r in enumerate(rows[:10]) if sum(1 for c in r if c.strip()) >= max(2, 0.6 * width)
               and not any(re.fullmatch(r"[\d.,:/ -]+", c) for c in r if c.strip())), None)
    if at is None:
        for r in rows:
            yield {f"c{i + 1}": c for i, c in enumerate(r) if c}
        return
    head = []
    for i, c in enumerate(rows[at]):                       # two columns with one name: both are kept
        c = c.strip() or f"c{i + 1}"
        head.append(f"{c}_{i + 1}" if c in head else c)
    for r in rows[:at]:
        yield {"text": " ".join(c for c in r if c)}
    for r in rows[at + 1:]:
        yield {(head[i] if i < len(head) else f"c{i + 1}"): c for i, c in enumerate(r) if c}


def _xls(path, name):
    import xlrd
    try:
        wb = xlrd.open_workbook(path, on_demand=True)
    except Exception as e:                                 # noqa: BLE001 -- xlrd raises many kinds
        raise Unreadable(f"the workbook is damaged or has a password ({e})") from None
    for s in wb.sheets():
        rows = [[xlrd.xldate_as_datetime(c.value, wb.datemode).isoformat() if c.ctype == 3 else c.value
                 for c in s.row(i)] for i in range(s.nrows)]
        for r in _table(rows):
            yield _sheet(s.name), r


def _xml_text(b, stop) -> list:
    """The text of an Office XML part, a line per paragraph. No XML parser: the file is
    not trusted, and only its text matters."""
    s = b.decode("utf-8", "replace")
    return [x for x in (html.unescape(re.sub(r"<[^<>]+>", "", p)).strip() for p in re.split(stop, s)) if x]


def _xl_date(v, from_1904) -> str:
    return (datetime(1899, 12, 30) + timedelta(days=float(v) + 1462 * from_1904)).isoformat(timespec="seconds")


def _xlsx(z):
    names = set(z.namelist())
    shared = []
    if "xl/sharedStrings.xml" in names:
        shared = ["".join(html.unescape(t) for t in re.findall(r"<t(?: [^<>]*)?>([^<]*)</t>", x)) for x in
                  z.read("xl/sharedStrings.xml").decode("utf-8", "replace").replace("<si/>", "</si>").split("</si>")[:-1]]
    dates = set()
    if "xl/styles.xml" in names:
        st = z.read("xl/styles.xml").decode("utf-8", "replace")
        custom = {i for i, code in re.findall(r'<numFmt [^>]*numFmtId="(\d+)"[^>]*formatCode="([^"]*)"', st)
                  if re.search(r"[ymdhs]", re.sub(r'"[^"]*"|\[[^\]]*\]|&quot;.*?&quot;', "", code), re.I)}
        xfs = re.search(r"<cellXfs.*?</cellXfs>", st, re.S)
        for i, x in enumerate(re.findall(r"<xf [^>]*", xfs.group(0) if xfs else "")):
            f = (re.search(r'numFmtId="(\d+)"', x) or [0, "0"])[1]
            if f in custom or f in {str(n) for n in (*range(14, 23), 45, 46, 47)}:
                dates.add(str(i))
    book = z.read("xl/workbook.xml").decode("utf-8", "replace") if "xl/workbook.xml" in names else ""
    titles = [html.unescape(t) for t in re.findall(r'<sheet [^<>]*?name="([^"]*)"', book)]
    from_1904 = bool(re.search(r'date1904="(?:1|true)"', book))
    sheets = sorted((n for n in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)),
                    key=lambda n: int(re.search(r"(\d+)\.xml", n)[1]))
    for k, n in enumerate(sheets):
        rows = []
        for row in z.read(n).decode("utf-8", "replace").split("</row>")[:-1]:
            cells = []
            for c in re.split(r"<c(?=[ />])", row)[1:]:
                at, _, body = c.partition(">")
                body = "" if at.endswith("/") else body.partition("</c>")[0]
                ref = re.search(r'r="([A-Z]+)\d+"', at)
                if ref:
                    col = 0
                    for ch in ref[1]:
                        col = col * 26 + ord(ch) - 64
                    cells += [""] * min(col - 1 - len(cells), 1000)
                t = (re.search(r'\bt="(\w+)"', at) or [0, ""])[1]
                v = re.search(r"<v>([^<]*)</v>", body)
                if t == "inlineStr":
                    v = "".join(html.unescape(x) for x in re.findall(r"<t(?: [^<>]*)?>([^<]*)</t>", body))
                elif v is None:
                    v = ""
                elif t == "s":
                    v = shared[int(v[1])] if int(v[1]) < len(shared) else ""
                else:
                    v = html.unescape(v[1])
                    if (re.search(r'\bs="(\d+)"', at) or [0, ""])[1] in dates and re.fullmatch(r"[\d.]+", v):
                        v = _xl_date(v, from_1904)
                cells.append(v)
            rows.append(cells)
        for r in _table(rows):
            yield _sheet(titles[k]) if k < len(titles) else f"sheet {k + 1}", r


# -- documents ------------------------------------------------------------------------
_ODF_STOP = r"</text:p>|</text:h>"


# What a document can do to the machine that opens it. Said in a row of its own, which the
# rules judge: its text is not judged, a report about an attack quotes the attack.
_STARTS = re.compile(r"\b(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)\b", re.I)
_MACRO_ACTS = re.compile(r"(?:^|[=:(]|\bThen\b|\bCall\b)[ \t]*(?:VBA\.|Interaction\.)*Shell\b[ \t]*[( ][ \t]*[\"\w]|"
                         r"ShellExecute|URLDownloadToFile|MSXML2\.(?:Server)?XMLHTTP|Win32_Process\b|ScriptControl\b|"
                         r"WindowsInstaller\.Installer|VirtualAlloc|CreateThread|\bpowershell\b|\bcmd(?:\.exe)? /c", re.I | re.M)
# These objects also give the Desktop's path: only with .Run or .Exec do they start something.
_MACRO_SHELL = re.compile(r"WScript\.Shell|Shell\.Application", re.I)
_MACRO_RUN = re.compile(r"(?<!Application)\.(?:Run|Exec)\b|(?<!books)(?<!Documents)\.Open\b", re.I)
_MACRO_AUTO = re.compile(r"\b(?:Auto_?(?:Open|Exec|Close)|(?:Document|Workbook)_(?:Open|Close|BeforeClose|Activate)|"
                         r"DocumentOpen|UserForm_(?:Initialize|Activate)|InkPicture\w*_Painted)\b", re.I)


_FIELD = re.compile(r"<w:instrText\b[^<>]*>([^<]*)</w:instrText>|\bw:instr=(?:\"([^\"]*)\"|'([^']*)')")
_DDE_LINK = re.compile(r"<ddeLink\b[^<>]*")
# On the internet, or a file server by address or full name: "\\FS01\Templates" is the office's own.
_FAR_TEMPLATE = re.compile(r"https?:|(?:file:/*)?[\\/]{2}[^\\/]*[.@][^\\/]*[\\/]|file://[^\\/]*[.@][^\\/]*/", re.I)
_REL = re.compile(r"\b(\w+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")


def _dde(xml):
    """The commands in a document's fields. Only fields: a report about an attack quotes them."""
    text = html.unescape("".join("".join(m) for m in _FIELD.findall(xml)))
    m = re.search(r"\bDDE(?:AUTO)?\b\s.{0,200}", text, re.S)
    if m and _STARTS.search(m[0]):
        yield "active content", {"active_content": "A field in the document starts a program", "text": m[0][:MAX_CELL]}


_ABOUT_DOC = {"creator": "author", "lastModifiedBy": "last_modified_by", "created": "created", "modified": "modified",
              "title": "title", "subject": "subject", "Company": "company", "Application": "application", "Template": "template"}


def _office(path, name):
    """Word, Excel, PowerPoint and OpenDocument: text, tables, links, macros."""
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if sum(i.file_size for i in z.infolist()) > 2 << 30:
            raise Unreadable("the document is larger than 2 GB when it is open")
        about = {}
        for n in ("docProps/core.xml", "docProps/app.xml"):
            for k, v in re.findall(r"<(?:\w+:)?(\w+)(?: [^<>]*)?>([^<]+)</", z.read(n).decode("utf-8", "replace")) if n in names else ():
                if k in _ABOUT_DOC and v.strip():
                    about[_ABOUT_DOC[k]] = html.unescape(v).strip()[:MAX_CELL]
        if about:
            yield "properties", about
        if any(n.startswith("xl/worksheets/") for n in names):
            yield from _xlsx(z)
        for n in names:
            if re.fullmatch(r"word/(document|header\d*|footer\d*|comments|footnotes)\.xml|ppt/(slides|notesSlides)/\w+\.xml",
                            n):
                b = z.read(n)
                yield from _dde(b.decode("utf-8", "replace"))
                for ln in _xml_text(b, r"</w:p>|</a:p>"):
                    yield "text", {"text": ln[:MAX_CELL]}
            elif n == "content.xml":
                for ln in _xml_text(z.read(n), _ODF_STOP):
                    yield "text", {"text": ln[:MAX_CELL]}
            elif n.startswith("xl/externalLinks/") and n.endswith(".xml"):
                for link in _DDE_LINK.findall(z.read(n).decode("utf-8", "replace")):
                    if _STARTS.search(link):
                        yield "active content", {"active_content": "A field in the document starts a program",
                                                 "text": html.unescape(link)[:MAX_CELL]}
        for n in names:
            if n.endswith(".rels"):
                for tag in re.findall(r"<Relationship\b[^<>]*>", z.read(n).decode("utf-8", "replace")):
                    rel = {k: a or b for k, a, b in _REL.findall(tag)}
                    if not rel.get("Target") or rel.get("TargetMode") != "External":
                        continue
                    u = html.unescape(rel["Target"])[:MAX_CELL]
                    yield "links", {"link": u, "in": n}
                    if rel.get("Type", "").endswith("/oleObject") and re.match(r"mhtml:|https?:.*!", u, re.I):
                        yield "active content", {"active_content": "The document runs a web page when it opens", "link": u}
                    elif rel.get("Type", "").endswith("/attachedTemplate") and _FAR_TEMPLATE.match(u):
                        yield "active content", {"active_content": "The document gets its template from another server",
                                                 "link": u}
            elif re.match(r"xl/macrosheets/[^/]+\.xml$", n):   # Excel 4 macros: formulas on a hidden sheet
                cells = [html.unescape(c) for c in re.findall(r"<f\b[^>]*>([^<]+)</f>", z.read(n).decode("utf-8", "replace"))]
                for c in cells:
                    yield "macro", {"module": n, "text": c[:MAX_CELL]}
                acts = next((c for c in cells if re.search(r"\b(EXEC|CALL|REGISTER)\(", c)), None)
                if acts:
                    book = z.read("xl/workbook.xml") if "xl/workbook.xml" in names else b""
                    yield "active content", {"active_content": "A macro starts a program when the document opens"
                                             if re.search(rb"auto_open", book, re.I) else "A macro can start a program",
                                             "module": n, "text": acts[:MAX_CELL]}
        macros = any(n.lower().endswith("vbaproject.bin") for n in names)
    if macros:
        yield from _macros(path, name)


def _macro_acts(text) -> str | None:
    """The line of a macro that starts a program or gets one from the internet."""
    m = _MACRO_ACTS.search(text) or _MACRO_RUN.search(text) and _MACRO_SHELL.search(text)
    return text[text.rfind("\n", 0, m.start() + 1) + 1:].lstrip("\n").split("\n", 1)[0].strip() if m else None


def _macros(path, name):
    procs, at = {}, ""
    for r in _velo("SELECT * FROM olevba(file=F)", path):
        where = r.get("ModuleName") or r.get("Type")
        for i, ln in enumerate(str(r.get("Code") or "").splitlines()):
            if not ln.strip() or ln.startswith("Attribute VB_"):
                continue
            yield "macro", {"module": where, "line_no": i + 1, "text": ln[:MAX_CELL]}
            if ln.lstrip().startswith("'"):                # a remark
                continue
            api = re.match(r"\s*(?:(?:Public|Private)\s+)?Declare\s+(?:PtrSafe\s+)?(?:Sub|Function)\s+(\w+)", ln, re.I)
            if api:                                        # a Windows function: it counts for who calls it
                procs.setdefault(api[1].lower(), []).append(ln)
                continue
            m = re.match(r"\s*(?:(?:Public|Private|Friend|Static)\s+)*(?:Sub|Function)\s+(\w+)", ln, re.I)
            at = m[1].lower() if m else at
            procs.setdefault(at, []).append(ln)
    texts = {k: "\n".join(v) for k, v in procs.items()}
    # What runs when the document opens: those procedures and each one they call.
    start = [k for k in texts if _MACRO_AUTO.fullmatch(k)]
    runs, todo = {}, list(start)
    while todo:
        k = todo.pop()
        if k not in runs:
            runs[k] = texts[k]
            todo += [w for w in set(re.findall(r"\w+", texts[k].lower())) if w in texts]
    acts = _macro_acts("\n".join(runs.values()))
    can = acts or _macro_acts("\n".join(texts.values()))
    if can:
        yield "active content", {"active_content": "A macro starts a program when the document opens" if acts
                                 else "A macro can start a program", "starts_with": ", ".join(start) if acts else None,
                                 "text": can[:MAX_CELL]}


def _rtf(path, name):
    """Rich text: its words, and an object that opens with it."""
    with open(path, "rb") as f:
        b = f.read(64 << 20).decode("latin-1")
    objects = re.findall(r"\\objclass\s+([\w.]+)", b)
    if "\\objupdate" in b or any(re.match(r"equation\.[23]\b", o, re.I) for o in objects) \
            or re.search(r"4571756174696f6e2e33", re.sub(r"\s", "", b[:4 << 20]), re.I):          # "Equation.3"
        yield "active content", {"active_content": "An object in the document opens with it",
                                 "text": ", ".join(sorted(set(objects)))[:MAX_CELL] or "OLE object"}
    text = re.sub(r"\{\\\*?\\?(?:fonttbl|colortbl|stylesheet|info|pict|objdata|themedata|datastore)\b[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "", b)
    text = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1]).decode("cp1252", "replace"), text)
    text = re.sub(r"\\(?:par|line|row)\b ?", "\n", text)
    text = re.sub(r"\\[a-z]+-?\d* ?|\\\*|[{}]", "", text)
    for ln in text.splitlines():
        if re.search(r"\w{2}", ln) and not re.fullmatch(r"[0-9a-fA-F\s]{40,}", ln):
            yield "text", {"text": ln.strip()[:MAX_CELL]}


def _ole(path, name):
    """The old Office container: a workbook has rows, everything else its text and macros."""
    with open(path, "rb") as f:
        b = f.read(200 << 20)
    vba, failed = "VBA".encode("utf-16-le") in b, None
    book = any(w.encode("utf-16-le") in b[:4 << 20] for w in ("Workbook", "Book"))
    del b
    if book:
        try:
            yield from _xls(path, name)
        except Unreadable as e:                            # a letter about a book, or a damaged workbook
            failed = e
    if failed or not book:
        yield from _strings(path, name)
    if vba:
        yield from _macros(path, name)
    if failed and not vba:
        raise failed


def _pdf(path, name):
    with open(path, "rb") as f:
        b = f.read(200 << 20)
    if re.search(rb"/Encrypt\b", b[-4096:] + b[:4096]):
        raise Unreadable("the PDF has a password")
    out, room = [], 64 << 20
    starts, end = re.compile(rb"(?<!end)stream\r?\n"), 0
    while end >= 0 and (m := starts.search(b, end)):
        end = b.find(b"endstream", m.end())
        d = zlib.decompressobj()
        try:
            t = d.decompress(b[m.end():end if end > 0 else len(b)], 8 << 20)
        except zlib.error:
            continue
        room -= len(t)
        if room < 0:
            break
        out.append(t)
    launch = next((m for t in (b, *out) for m in [re.search(rb"/S\s*/Launch\b.{0,300}", t, re.S)] if m), None)
    if launch:
        yield "active content", {"active_content": "The PDF starts a program",
                                 "text": launch[0].decode("latin-1")[:MAX_CELL]}
    for what in (b"/JavaScript", b"/EmbeddedFile", b"/OpenAction"):
        if any(what in t for t in (b, *out)):
            yield "features", {"text": f"the PDF contains {what.decode()[1:]}"}
    seen = set()
    for t in (b, *out):
        for u in re.findall(rb"/URI\s*\(((?:[^()\\]|\\.)*)\)", t):
            u = u.decode("latin-1")
            if u not in seen:
                seen.add(u)
                yield "links", {"link": u[:MAX_CELL]}
    for t in out:
        if b"BT" not in t or b"Tj" not in t and b"TJ" not in t:
            continue
        for block in re.split(rb"\bT[dDm*]\b|\bET\b", t):
            s = b"".join(re.findall(rb"\(((?:[^()\\]|\\.)*)\)", block)).decode("latin-1")
            s = re.sub(r"\\([()\\])", r"\1", s).strip()
            if len(s) > 1 and s.isprintable():
                yield "text", {"text": s[:MAX_CELL]}


def _picture(path, name):
    from PIL import ExifTags, Image
    try:
        with Image.open(path) as im:
            row = {"width": im.width, "height": im.height, "format": im.format}
            ex = im.getexif()
            for src in (ex, ex.get_ifd(0x8769), ex.get_ifd(0x8825)):
                for k, v in src.items():
                    k = str(ExifTags.TAGS.get(k) or ExifTags.GPSTAGS.get(k) or k)
                    if not isinstance(v, dict):
                        row[k] = _cell(v if isinstance(v, (str, bytes, int)) else str(v))
    except Exception as e:                                 # noqa: BLE001 -- PIL raises many kinds
        raise Unreadable(f"the picture cannot be opened ({type(e).__name__})") from None
    yield "picture", row


def _leaves(o, at=""):
    """A JSON document as lines: "a.b: value", and one line for each flat record of a list."""
    if isinstance(o, dict) and o and at and not any(isinstance(v, (dict, list)) for v in o.values()):
        yield f"{at}: " + ", ".join(f"{k}={v}" for k, v in o.items())
    elif isinstance(o, dict):
        for k, v in o.items():
            yield from _leaves(v, f"{at}.{k}" if at else str(k))
    elif isinstance(o, list) and any(isinstance(v, (dict, list)) for v in o):
        for v in o:
            yield from _leaves(v, at or "value")
    else:
        yield f"{at or 'value'}: " + (", ".join(map(str, o)) if isinstance(o, list) else str(o))


def readable(path):
    """A document's text for external_logs, a piece at a time: JSON as one "name: value"
    line per value, and a line longer than a row keeps cut into several."""
    from . import external_logs, native
    if native.on():
        yield from native.readable(path)
        return
    text = None
    if os.path.getsize(path) < 32 << 20:
        with contextlib.suppress(Unreadable):              # a small .gz can hold much text
            text = external_logs.read_text(path, 32 << 20)
    if text is not None:
        if text.lstrip()[:1] in ("{", "["):
            try:
                text = "\n".join(_leaves(json.loads(text)))
            except (ValueError, RecursionError):
                pass
        yield _wrap(text)
        return
    for text in external_logs.pieces(path):
        yield _wrap(text)


def _wrap(text, at=3900) -> str:
    if max(map(len, text.splitlines()), default=0) <= at:
        return text
    return "\n".join(ln[i:i + at] for ln in text.splitlines() for i in range(0, max(len(ln), 1), at))


_HIST_TIME = re.compile(r"^#(\d{9,10})$|^: (\d{9,10}):\d+;")


def _history(path, name):
    """A shell history: the commands somebody ran, with their times when it has them."""
    from . import external_logs
    shell, when = "powershell" if "consolehost" in name.lower() else "shell", None
    for i, ln in enumerate(external_logs.read_text(path).splitlines()):
        m = _HIST_TIME.match(ln)
        if m:
            when = _unix(m[1] or m[2])
            ln = ln[m.end():] if m[2] else ""
        if ln.strip():
            yield "commands", {"time": when, "line_no": i + 1, f"{shell}_command": ln.strip()[:MAX_CELL]}


def _autostart(path, name):
    """A scheduled task, a cron table or a systemd service: what the machine starts by itself."""
    from . import external_logs
    text = external_logs.read_text(path)
    for i, ln in enumerate(text.splitlines()):
        if ln.strip():
            yield "text", {"line_no": i + 1, "text": ln.strip()[:MAX_CELL]}
    if "<Task" in text[:4000]:
        def tag(t, part=text):
            return " ".join(html.unescape((re.search(rf"<{t}>(.*?)</{t}>", part, re.S) or ["", ""])[1]).split())
        for run in re.findall(r"<Exec\b.*?</Exec>", text, re.S) or re.findall(r"<ComHandler\b.*?</ComHandler>", text, re.S):
            yield "autostart", {"autostart": f"{tag('Command', run) or tag('ClassId', run)} {tag('Arguments', run)}".strip(),
                                "started_by": tag("URI") or os.path.basename(name), "created": tag("Date") or None,
                                "author": tag("Author") or None, "user": tag("UserId") or None}
        return
    base = os.path.basename(name)
    # The system's own tables name the account before the command; a personal table is the account's.
    whose = re.search(r"(^|[/\\])(etc[/\\]crontab|cron\.d[/\\][^/\\]+)$", name)
    owner = base if re.search(r"(spool[/\\]cron|crontabs)[/\\]", name) else None
    for i, ln in enumerate(text.splitlines()):
        ln = ln.strip()
        if name.lower().endswith(".service"):
            m = re.match(r"Exec\w*\s*=\s*[-@:+!]*(.*)", ln)
            who, run = None, m and m[1]
        else:
            m = re.match(r"(@\w+\s+|(?:[\d*/,A-Za-z-]+\s+){5})?(.*)", ln)
            who, run = owner, m[2]
            if m[1] and (u := re.match(r"([a-z_][\w.-]*)\s+(\S.*)", run)) and (whose or u[1] == "root"):
                who, run = u.groups()
        if run and not ln.startswith("#") and not re.match(r"[A-Z_]+\s*=", run):
            yield "autostart", {"autostart": run[:MAX_CELL], "started_by": base, "user": who, "line_no": i + 1}


def _script(path, name):
    """A script: what it would do. Nothing says that it ran."""
    from . import external_logs
    text = external_logs.read_text(path)
    if re.search(r"\.ps[md]?1$", name, re.I):
        for i in range(0, len(text), 29_000):              # they overlap: a command on the border is in one of them
            yield "script", {"script": os.path.basename(name), "powershell_command": text[i:i + 30_000]}
        return
    for i, ln in enumerate(text.splitlines()):
        ln = ln.strip()
        if ln and not re.match(r"(#|::|rem\b|')", ln, re.I):
            yield "script", {"script": os.path.basename(name), "line_no": i + 1, "shell_command": ln[:MAX_CELL]}


# -- programs and unknown files ----------------------------------------------------------
_RUNS = re.compile(rb"[\x20-\x7e\t]{6,2000}|(?:[\x20-\x7e]\x00){6,1000}")


def _strings(path, name):
    n, pos = 0, 0
    with open(path, "rb") as f:
        while n < MAX_STRINGS and (b := f.read(8 << 20)):
            for m in _RUNS.finditer(b):
                s = m.group().replace(b"\0", b"").decode("ascii").strip()
                if len(set(s)) > 3 and re.search(r"[A-Za-z]{3}", s):
                    n += 1
                    yield "strings", {"offset": pos + m.start(), "text": s}
                    if n >= MAX_STRINGS:
                        return
            pos += len(b)


def _program(path, name):
    with open(path, "rb") as f:
        pe = f.read(2) == b"MZ"
    if pe:
        for r in _velo("SELECT parse_pe(file=F) AS P, authenticode(filename=F) AS A FROM scope()", path):
            p, a = r.get("P") or {}, r.get("A") or {}
            v = p.get("VersionInformation") or {}
            if p:
                yield "program", {"compiled": (p.get("FileHeader") or {}).get("TimeDateStamp"), "imphash": p.get("ImpHash"),
                                  "product": v.get("ProductName"), "company": v.get("CompanyName"),
                                  "original_name": v.get("OriginalFilename"), "pdb": p.get("PDB"),
                                  "signer": a.get("SubjectName"), "signature": a.get("Trusted"),
                                  "imports": json.dumps(p.get("Imports") or [])[:MAX_CELL],
                                  "exports": json.dumps(p.get("Exports") or [])[:2000]}
    yield from _strings(path, name)


# -- network captures --------------------------------------------------------------------
def _packets(path):
    """(time, link type, bytes) of a pcap or pcapng file."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            yield from _pcapng(f)
            return
        order = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        frac = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
        link = struct.unpack(order + "I", f.read(20)[16:20])[0] & 0xFFFF
        while len(h := f.read(16)) == 16:
            s, u, n, _ = struct.unpack(order + "IIII", h)
            if n > 1 << 20:
                return                                     # damaged from here on
            yield s + u / frac, link, f.read(n)


def _pcapng(f):
    order, links = "<", []
    while len(h := f.read(8)) == 8:
        if h[:4] == b"\x0a\x0d\x0d\x0a":
            bom = f.read(4)
            order = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            links, n = [], struct.unpack(order + "I", h[4:])[0]
            f.read(n - 12)
            continue
        kind, n = struct.unpack(order + "II", h)
        if n < 12 or n > 64 << 20:
            return
        b = f.read(n - 8)
        if kind == 1:
            res, p = 1e6, 8
            while p + 4 <= len(b) - 4:
                code, ln = struct.unpack_from(order + "HH", b, p)
                if code == 9 and ln:
                    res = 2 ** (b[p + 4] & 127) if b[p + 4] & 128 else 10 ** b[p + 4]
                if not code:
                    break
                p += 4 + (ln + 3) // 4 * 4
            links.append((struct.unpack_from(order + "H", b)[0], res))
        elif kind == 6 and len(b) >= 20:
            i, hi, lo, cap, _ = struct.unpack_from(order + "IIIII", b)
            if i < len(links):
                yield ((hi << 32) | lo) / links[i][1], links[i][0], b[20:20 + cap]


_ETH = {0x0800: 4, 0x86DD: 6}


def _ip(link, b):
    """The IP packet inside a frame, or None."""
    if link == 1:
        t, p = struct.unpack_from("!H", b, 12)[0], 14
        while t in (0x8100, 0x88A8):
            t, p = struct.unpack_from("!H", b, p + 2)[0], p + 4
        return b[p:] if t in _ETH else None
    if link == 113:
        return b[16:] if struct.unpack_from("!H", b, 14)[0] in _ETH else None
    if link == 276:
        return b[20:] if struct.unpack_from("!H", b)[0] in _ETH else None
    if link in (0, 108):
        return b[4:]
    return b if link in (12, 14, 101, 228, 229) else None


def _addr(b) -> str:
    import ipaddress
    return str(ipaddress.ip_address(b))


def _dns_name(b, p):
    out, hops, end = [], 0, None
    while p < len(b) and hops < 40:
        n = b[p]
        if n & 0xC0 == 0xC0:
            end = end or p + 2
            p, hops = struct.unpack_from("!H", b, p)[0] & 0x3FFF, hops + 1
            continue
        p += 1
        if not n:
            break
        out.append(b[p:p + n].decode("latin-1"))
        p, hops = p + n, hops + 1
    return ".".join(out), end or p


_QT = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


def _dns(b):
    _, fl, qd, an = struct.unpack_from("!HHHH", b)
    if qd != 1 or fl & 0x7800:
        return None
    q, p = _dns_name(b, 12)
    qt = struct.unpack_from("!H", b, p)[0]
    p, ans = p + 4, []
    for _ in range(min(an, 30)):
        _, p = _dns_name(b, p)
        t, _, _, n = struct.unpack_from("!HHIH", b, p)
        d = b[p + 10:p + 10 + n]
        ans.append(_addr(d) if t in (1, 28) and len(d) in (4, 16) else _dns_name(b, p + 10)[0] if t in (2, 5, 12)
                   else d[1:].decode("latin-1") if t == 16 else "")
        p += 10 + n
    return {"query": q, "Z": fl >> 4 & 4, "qtype_name": _QT.get(qt, str(qt)), "answers": ",".join(a for a in ans if a)[:MAX_CELL],
            "rcode_name": {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(fl & 15, str(fl & 15))
            if fl & 0x8000 else None}


def _sni(b):
    """The server name of a TLS ClientHello."""
    if len(b) < 50 or b[0] != 22 or b[5] != 1:
        return None
    p = 43 + 1 + b[43]
    p += 2 + struct.unpack_from("!H", b, p)[0]
    p += 1 + b[p]
    end = min(len(b), p + 2 + struct.unpack_from("!H", b, p)[0])
    p += 2
    while p + 4 <= end:
        t, n = struct.unpack_from("!HH", b, p)
        if t == 0:
            return b[p + 9:p + 4 + n].decode("ascii", "replace")
        p += 4 + n
    return ""


_HTTP = re.compile(rb"(GET|POST|PUT|HEAD|DELETE|OPTIONS|CONNECT|PROPFIND|PATCH) (\S+) HTTP/1\.[01]\r?\n")


def _capture(path, name):
    """Connections, DNS, HTTP and TLS names, in Zeek's column names: the same rules and
    columns as a Zeek log. Payloads are not kept."""
    flows, dns, http, tls, asked = {}, [], [], [], {}
    for ts, link, fr in _packets(path):
        if not 0 <= ts < 4.1e9:                            # no clock says this: a damaged packet
            continue
        try:
            b = _ip(link, fr)
            if not b:
                continue
            if b[0] >> 4 == 4:
                proto, p, src, dst = b[9], (b[0] & 15) * 4, b[12:16], b[16:20]
                if struct.unpack_from("!H", b, 6)[0] & 0x1FFF:
                    continue                               # a later fragment has no ports
                size = struct.unpack_from("!H", b, 2)[0]
            elif b[0] >> 4 == 6:
                proto, p, src, dst, size = b[6], 40, b[8:24], b[24:40], 40 + struct.unpack_from("!H", b, 4)[0]
            else:
                continue
            sp = dp = fl = 0
            data = b""
            if proto == 6:
                sp, dp = struct.unpack_from("!HH", b, p)
                fl, data = b[p + 13], b[p + (b[p + 12] >> 4) * 4:size]
            elif proto == 17:
                sp, dp = struct.unpack_from("!HH", b, p)
                data = b[p + 8:size]
            elif proto not in (1, 58):
                continue
            key, back = (src, sp, dst, dp, proto), (dst, dp, src, sp, proto)
            fwd = key in flows or back not in flows and not (fl & 0x12 == 0x12)
            k = key if fwd else back
            c = flows.get(k)
            if c is None:
                if len(flows) >= MAX_FLOWS:
                    continue
                c = flows[k] = [ts, ts, 0, 0, 0, 0, 0]
            c[1] = ts
            c[2 if fwd else 3] += len(data)
            c[4 if fwd else 5] += 1
            c[6] |= fl << (0 if fwd else 8)
            if not data:
                continue
            ids = {"ts": _iso(_EPOCH + timedelta(seconds=ts)), "id.orig_h": _addr(k[0]), "id.orig_p": k[1],
                   "id.resp_h": _addr(k[2]), "id.resp_p": k[3]}
            if proto == 17 and 53 in (sp, dp) and len(dns) < MAX_FLOWS:
                d = _dns(data)
                if d and d["rcode_name"] is None:
                    asked[(k, data[:2])] = len(dns)
                    dns.append({**ids, **d})
                elif d:
                    i = asked.pop((k, data[:2]), None)     # the answer completes the question's row
                    if i is None:
                        dns.append({**ids, **d})
                    else:
                        dns[i].update(d)
            elif proto == 6 and data[:1] == b"\x16" and fwd:
                s = _sni(data)
                if s is not None and len(tls) < MAX_FLOWS:
                    tls.append({**ids, "server_name": s or None})
            elif proto == 6 and (m := _HTTP.match(data)) and len(http) < MAX_FLOWS:
                h = {a.lower(): v for a, v in re.findall(r"^([\w-]+): *([^\r\n]*)", data.decode("latin-1"), re.M)}
                http.append({**ids, "method": m[1].decode(), "host": h.get("host"), "uri": m[2].decode("latin-1")[:MAX_CELL],
                             "user_agent": h.get("user-agent"), "referrer": h.get("referer")})
                c.append(len(http) - 1)
            elif proto == 6 and data[:7] == b"HTTP/1." and len(c) > 7:
                i = c.pop(7)
                http[i]["status_code"] = data[9:12].decode("latin-1")
                ct = re.search(rb"\r\nContent-Type: *([^\r\n;]+)", data, re.I)
                http[i]["resp_mime_types"] = ct[1].decode("latin-1") if ct else None
        except (struct.error, IndexError, ValueError):
            continue
    names = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}
    for (src, sp, dst, dp, proto), c in flows.items():
        syn, ack, rst = c[6] & 2, c[6] >> 8 & 0x12 == 0x12, c[6] >> 8 & 4
        yield "conn", {"ts": _iso(_EPOCH + timedelta(seconds=c[0])), "id.orig_h": _addr(src), "id.orig_p": sp,
                       "id.resp_h": _addr(dst), "id.resp_p": dp, "proto": names[proto], "duration": round(c[1] - c[0], 3),
                       "orig_bytes": c[2], "resp_bytes": c[3], "orig_pkts": c[4], "resp_pkts": c[5],
                       "conn_state": ("SF" if ack else "REJ" if rst else "S0" if syn else "OTH") if proto == 6 else
                       "SF" if c[5] else "S0"}
    for what, rows in (("dns", dns), ("http", http), ("ssl", tls)):
        for r in rows:
            yield what, r


# -- e-mail ------------------------------------------------------------------------------
_URL = re.compile(r"\bhttps?://[^\s\"'<>)\]]+", re.I)


def _mail_row(m) -> dict:
    def h(k):
        return re.sub(r"\s+", " ", str(m.get(k) or ""))[:MAX_CELL] or None
    try:
        when = _iso(email.utils.parsedate_to_datetime(str(m.get("Date"))))
    except (TypeError, ValueError, AttributeError):
        when = h("Date")
    body = []
    for p in m.walk():
        if p.get_content_maintype() == "text" and not p.get_filename():
            try:
                body.append(p.get_content())
            except (LookupError, ValueError):
                body.append((p.get_payload(decode=True) or b"").decode("latin-1"))
    text = "\n".join(body)
    auth = " ".join(str(x) for x in m.get_all("Authentication-Results") or [])
    return {k: v for k, v in {
        "time": when, "sender": h("From"), "recipient": h("To"), "cc": h("Cc"), "reply_to": h("Reply-To"),
        "return_path": h("Return-Path"), "subject": h("Subject"), "message_id": h("Message-ID"),
        "sending_ip": (h("X-Originating-IP") or "").strip("[]") or None, "mailer": h("X-Mailer"),
        "authentication": ", ".join(dict.fromkeys(re.findall(r"\b(?:spf|dkim|dmarc)=\w+", auth))) or None,
        "received": " | ".join(re.sub(r"\s+", " ", str(x)) for x in m.get_all("Received") or [])[:MAX_CELL] or None,
        "links": "\n".join(dict.fromkeys(html.unescape(u) for u in _URL.findall(text)))[:MAX_CELL] or None,
        "attachments": ", ".join(p.get_filename() or p.get_content_type() for p in m.iter_attachments()) or None,
        "body": re.sub(r"\s+", " ", html.unescape(re.sub(r"<(?:style|script)\b.*?(?:</(?:style|script)>|\Z)|<[^<>]+>", " ", text,
                                                       flags=re.S | re.I)))[:MAX_CELL * 2],
    }.items() if v}


def _message(path):
    with open(path, "rb") as f:
        return email.message_from_binary_file(f, policy=email.policy.default)


def _mail(path, name):
    yield "message", _mail_row(_message(path))


def _attachments(path, tmp):
    """Each attachment, saved as a file next to `tmp`."""
    for i, p in enumerate(_message(path).iter_attachments()):
        data = p.get_payload(decode=True)
        if data is None and p.get_content_type() == "message/rfc822":
            data = p.get_content().as_bytes()
        if data:
            with open(f"{tmp}.{i}", "wb") as f:
                f.write(data)
            yield re.sub(r"[\\/\0]+", "_", p.get_filename() or p.get_content_type().replace("/", ".")), f"{tmp}.{i}"


def _mbox(path, name):
    def one(lines):
        return "messages", _mail_row(email.message_from_bytes(b"".join(lines), policy=email.policy.default))
    buf: list = []
    with open(path, "rb") as f:
        for ln in f:
            if ln.startswith(b"From ") and buf and not buf[-1].strip():
                yield one(buf)
                buf = []
            elif not (ln.startswith(b"From ") and not buf) and len(ln) < 1 << 20:
                buf.append(ln)
    if buf:
        yield one(buf)


# -- which reader ---------------------------------------------------------------------------
# type -> (reader, may the detection rules judge its rows)
READERS = {
    "Windows event log": (_evtx, True), "Windows registry file": (_registry, True),
    "Windows prefetch file": (_prefetch, False), "NTFS file table": (_mft, False), "NTFS change journal": (_usn, False),
    "recycle bin record": (_recycled, False), "Windows shortcut": (_lnk, True), "Windows ESE database": (_ese, False),
    "Outlook data file": (_pst, False), "Linux journal": (_journal, True), "Linux logon records": (_utmp, True),
    "property list": (_plist, True), "autostart file": (_autostart, True), "SQLite database": (_sqlite, False), "spreadsheet or document": (_office, True),
    "Office document": (_ole, True), "PDF document": (_pdf, True), "rich text": (_rtf, True), "picture": (_picture, False),
    "program": (_program, False), "network capture": (_capture, True), "e-mail": (_mail, True), "mailbox": (_mbox, True),
    "binary file": (_strings, False), "shell history": (_history, True), "script": (_script, True),
}
# What a document says is not judged, only what it does; of a registry, only what starts by itself.
QUIET_SETS = ("text", "links", "features", "values", "settings", "properties")
# What a file with a password or a key in it looks like. Its rows stay in the case; its text
# never goes to a model.
_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY|PuTTY-User-Key-File-\d|\bAKIA[0-9A-Z]{16}\b|"
                  r"^[ \t]*[\w.-]*(?:passw(?:or)?d|secret|token|api_?key|access_?key)[\w.-]*[ \t]*[:=][ \t]*\S+[ \t]*\r?$", re.I | re.M)
_SECRET = re.compile(r"\b\w*(?:passw(?:or)?d|secret|token|api_?key|access_?key|connection_?string)\w*[\"']?\s*(?:=|:\s*[\"'\w])|"
                     r"\bconnectionstring\b", re.I)
_SETTING = re.compile(r"^[ \t]*(?:export[ \t]+)?[A-Za-z][\w.-]*[ \t]*=", re.M)
_CODE_FILE = re.compile(r"(^|[/\\])\.env[^/\\]*$|\.(?:env|config|conf|cnf|cfg|ini|properties|ya?ml|toml|xml|vb[se]?|jse?|ts|wsf|py|pl|rb|php|"
                        r"aspx?|jsp|cs|java|go|c|cpp|h|sql|tf|tfvars|ppk|pem|key)(?:\.txt)?$", re.I)


def is_secret(text) -> bool:
    """A key, or a list of settings: nothing a person wrote."""
    lines = sum(1 for ln in text.splitlines() if ln.strip())
    return bool(_KEY.search(text)) or lines >= 2 and len(_SETTING.findall(text)) * 2 >= lines


def for_model(name, text) -> bool:
    """May the case's model read this file? Not when it is code, settings, or has a secret."""
    from . import native
    if native.on() and (told := native.lib._for_model(name or "", text)) is not None:
        return told                                        # None: only the code below knows
    return not (_CODE_FILE.search(name or "") or is_secret(text) or _SECRET.search(text))


# A private key's text is a secret, not evidence: its hash is enough to recognise it.
_HASH_ONLY = ("certificate or key",)


class _Names:
    """A tar's stream. A file name in it can be gigabytes long, and tarfile reads it whole."""
    left = 64 << 20

    def __init__(self, f):
        self.f = f

    def read(self, n):
        self.left -= n
        if self.left < 0:
            raise Unreadable("the archive has a file name that is too long: extract it, then add the folder")
        return self.f.read(n)


def _members(path, what, tmp, grow=lambda n: None):
    """(name, path) of each file in an archive, extracted one at a time to `tmp`: a name
    inside the archive is never used as a path on the server. `grow` is told of each
    16 MB written and raises Unreadable when that is too much."""
    from . import native

    def save(src):
        with open(tmp, "wb") as out:
            while chunk := src.read(1 << 24):
                grow(len(chunk))
                out.write(chunk)
        return tmp
    if what == "zip":
        with zipfile.ZipFile(path) as z:
            infos = [i for i in z.infolist() if not i.is_dir() and (i.file_size or i.compress_size > 2)]
            if infos and all(i.flag_bits & 1 for i in infos):
                raise Unreadable("the zip has a password: extract it, then add the folder")
            for i in _by_host(infos, lambda x: x.filename):
                if i.flag_bits & 1:
                    yield i.filename, Unreadable("it has a password")
                    continue
                if not i.file_size:
                    yield i.filename, Unreadable("the zip gives a wrong size for it: extract it, then add it")
                    continue
                if i.file_size > 256 << 20 and re.search(_BIG, i.filename, re.I):
                    yield i.filename, Unreadable("memory dump or disk image: add it on the Volatile Memory page "
                                                 "or the Timesketch page")
                    continue
                try:
                    with z.open(i) as src:
                        # Deflate: the library unpacks it; when it cannot, save() tells why.
                        if not (native.on() and i.compress_type == zipfile.ZIP_DEFLATED and native.lib._unzip(
                                str(path), src._orig_compress_start, i.compress_size, i.file_size, i.CRC, tmp, grow)):
                            save(src)
                except Unreadable as e:
                    yield i.filename, e
                    continue
                except Exception as e:                     # noqa: BLE001 -- one file, not the archive
                    if isinstance(e, OSError) and e.errno or isinstance(e, MemoryError):
                        raise
                    yield i.filename, Unreadable(f"it cannot be extracted ({e or type(e).__name__})")
                    continue
                yield i.filename, tmp
    elif what == "tar":
        with open(path, "rb") as f:
            m = f.read(3)
        op = gzip.open if m[:2] == b"\x1f\x8b" else bz2.open if m == b"BZh" else lzma.open if m == b"\xfd7z" else open
        with op(path, "rb") as f, tarfile.open(fileobj=_Names(f), mode="r|") as t:      # one pass: it cannot seek
            for i in t:
                if i.isfile() and i.size:
                    try:
                        t.fileobj.fileobj.left = i.size + _Names.left
                        got = save(t.extractfile(i))
                    except Unreadable as e:
                        got = e
                    yield i.name, got
    else:
        op = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[what]
        with op(path, "rb") as src:
            yield None, save(src)


_BIG = r"\.(?:e01|vmdk|vhdx?|qcow2|vdi|mem|vmem|lime|dmp|raw|dd|img)$"


def _by_host(items, name):
    """Event logs first, then the SYSTEM registry file: they say which machine the other files came from."""
    return sorted(items, key=lambda i: 0 if re.search(r"(System|Security|Application)\.evtx$", name(i)) else
                  1 if name(i).lower().endswith(".evtx") else 2 if re.search(r"config[/\\]SYSTEM$", name(i), re.I) else 3)


_ROOT = re.compile(r"(?:^|/)(?:uploads|[A-Za-z](?::|%3A)?|Windows|Users|ProgramData|\$\w+|var|etc|home)(?=/)", re.I)
_OWNER = re.compile(r"(?:^|/)(?:Users|home|Documents and Settings)/([^/]+)/", re.I)
_NOT_OWNER = {"public", "default", "default user", "all users", "defaultapppool"}


def root_of(name) -> str:
    """The folder that holds one machine's files: what stands before C/, Windows/ ..."""
    m = _ROOT.search(name)
    return name[:m.start()] if m else os.path.dirname(name)


def owner_of(name) -> str | None:
    """The account whose profile folder the file came from."""
    m = _OWNER.search(name.replace("\\", "/"))
    return m[1] if m and m[1].lower() not in _NOT_OWNER else None


BOMB_RATIO, BOMB_FROM = 200, 2 << 30     # real logs compress 20 to 100 times
BOMB = (f"the archive becomes more than {BOMB_RATIO} times larger when it is extracted. Intact stopped to keep the "
        f"disk free: extract it, then add the files that you need")


def _grow(state, room):
    """Keeps an archive from filling the disk: a small one can hold petabytes."""
    def grow(n):
        state["out"] += n
        if state["out"] > max(BOMB_FROM, BOMB_RATIO * state["in"]):
            raise Unreadable(BOMB)
        try:
            room(n)
        except ValueError as e:
            raise Unreadable(f"there is not enough free disk space to extract it ({e})")
    return grow


# These only pass on what the Velociraptor program gives, which is a process of its own.
_DIRECT = {_evtx, _registry, _prefetch, _usn, _recycled, _lnk, _ese, _pst, _journal}


def parts(path, name, workdir, *, helper, stopped=lambda: False, room=lambda n: None, _depth=0, _state=None):
    """Every file in `path`: itself, or what is inside when it is an archive or a mail."""
    from . import file_types
    head, tail = ends(path)
    size = os.path.getsize(path)
    state = _state if _state is not None else {"files": 0, "in": size, "out": 0}
    got = file_types.identify(name, size, head, tail)
    kind = got["type"]
    state["files"] += 1
    if state["files"] > MAX_MEMBERS:
        raise Unreadable(f"it holds more than {MAX_MEMBERS:,} files: extract it, then add the folders you need")
    box = file_types.archive_of(head) if kind in ("archive", "KAPE collection", "Velociraptor collection",
                                                  "Velociraptor hunt") else None
    if kind in READERS and file_types.archive_of(head) in ("gzip", "bzip2", "xz"):       # mail.eml.gz
        box = file_types.archive_of(head)
    if box or kind == "archive":
        if not box:
            yield Part(name, kind, path, note="Intact cannot open this archive type: extract it, then add the folder",
                       depth=_depth)
            return
        if _depth >= MAX_DEPTH:
            yield Part(name, kind, path, note=f"it is more than {MAX_DEPTH} archives deep", depth=_depth)
            return
        tmp = os.path.join(workdir, f"m{_depth}")
        try:
            for inner, p in _members(path, box, tmp, _grow(state, room)):
                if stopped():
                    raise ValueError("stopped")
                inner = inner or re.sub(r"\.(gz|bz2|xz|tgz|txz|tbz2?)$", "", os.path.basename(name), flags=re.I)
                full = f"{name}/{inner}" if _depth else inner
                if isinstance(p, Unreadable):
                    yield Part(full, "archive", None, note=str(p), depth=_depth + 1)
                    continue
                yield from parts(p, full.replace("\\", "/"), workdir, helper=helper, stopped=stopped, room=room,
                                 _depth=_depth + 1, _state=state)
        except Unreadable as e:
            yield Part(name, kind, path, note=str(e), depth=_depth)
        except Exception as e:                             # noqa: BLE001 -- a damaged archive fails in many ways
            if stopped() or isinstance(e, OSError) and e.errno or isinstance(e, MemoryError):    # not the archive
                raise
            yield Part(name, kind, None, note=f"the archive is damaged: the files after this point are missing ({e})",
                       depth=_depth)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return
    if got["kind"] == "skip":
        yield Part(name, kind, path, note=got.get("why") or "", depth=_depth)
    elif kind in _HASH_ONLY:
        yield Part(name, kind, path, quiet=True, depth=_depth)
    elif kind in READERS:
        fn, judge = READERS[kind]
        yield Part(name, kind, path, sets=fn(path, name) if fn in _DIRECT else helper.rows(kind, path, name),
                   quiet=not judge, depth=_depth)
        if kind == "e-mail" and _depth < MAX_DEPTH:
            try:
                # All of them first: the helper reads one file at a time, and these need it too.
                for inner, p in list(helper.rows("attachments", path, os.path.join(workdir, f"a{_depth}"))):
                    yield from parts(p, f"{name}/{inner}", workdir, helper=helper, stopped=stopped, room=room,
                                     _depth=_depth + 1, _state=state)
                    os.unlink(p)
            except ValueError as e:
                if stopped():
                    raise
                yield Part(f"{name}/attachments", kind, None, note=str(e), depth=_depth + 1)
    else:
        yield Part(name, kind, path, quiet=kind == "text", depth=_depth)
