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

from . import native

BATCH = 20_000                 # rows handed over at once, or this much text in them
BATCH_CHARS = 32 << 20
MAX_DEPTH = 4                  # an archive in an archive in ...
MAX_MEMBERS = 50_000
MAX_CELL = 8_000


class Unreadable(ValueError):
    """The file cannot be opened: the text says what to do."""


class Damaged(Unreadable):
    """The reader could not take the file; its readable text is still kept."""


def plain(name):
    """A file name of a tar that is not UTF-8 as text: the library and the database refuse its raw bytes."""
    return str(name).encode("utf-8", "replace").decode()


class Part:
    """One file. `sets` is an iterator of (set name, row): the rows of one set share
    their columns (a database's tables, a capture's protocols)."""

    def __init__(self, name, kind, path=None, sets=None, quiet=False, depth=0, note=""):
        self.name, self.kind, self.path, self.sets = plain(name), kind, path, sets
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
        yield from rows_of("binary file", path, name)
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


def readable(path):
    """A document's text for external_logs, a piece at a time: JSON as one "name: value"
    line per value, and a line longer than a row keeps cut into several."""
    yield from native.lib._readable(str(path))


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
    yield from rows_of("binary file", path, name)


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
# type -> (reader, may the detection rules judge its rows). None: rows_of reads it
READERS = {
    "Windows event log": (_evtx, True), "Windows registry file": (_registry, True),
    "Windows prefetch file": (_prefetch, False), "NTFS file table": (None, False), "NTFS change journal": (None, False),
    "recycle bin record": (_recycled, False), "Windows shortcut": (_lnk, True), "Windows ESE database": (_ese, False),
    "Outlook data file": (_pst, False), "Linux journal": (_journal, True), "Linux logon records": (None, True),
    "property list": (_plist, True), "autostart file": (_autostart, True), "SQLite database": (_sqlite, False), "spreadsheet or document": (_office, True),
    "Office document": (_ole, True), "PDF document": (_pdf, True), "rich text": (_rtf, True), "picture": (_picture, False),
    "program": (_program, False), "network capture": (None, True), "e-mail": (_mail, True), "mailbox": (_mbox, True),
    "binary file": (None, False), "shell history": (_history, True), "script": (_script, True),
}
# What a document says is not judged, only what it does; of a registry, only what starts by itself.
QUIET_SETS = ("text", "links", "features", "values", "settings", "properties")


def is_secret(text) -> bool:
    """A key, or a list of settings: nothing a person wrote. Its rows stay in the case; its text never goes to a model.
    A text that the engine cannot judge counts as one."""
    return native.lib._is_secret(text) is not False


def for_model(name, text) -> bool:
    """May the case's model read this file? Not when it is code, settings, or has a secret."""
    return native.lib._for_model(name or "", text) is True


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
    def save(src):
        with open(tmp, "wb") as out:
            while chunk := src.read(1 << 24):
                grow(len(chunk))
                out.write(chunk)
        return tmp

    def before_damage(src):
        """The file as far as it can be unpacked, then the error."""
        why = None
        with open(tmp, "wb") as out:
            try:
                while chunk := src.read1(1 << 16):         # read() drops what it has when the data ends too early
                    grow(len(chunk))
                    out.write(chunk)
            except (EOFError, OSError, zlib.error, lzma.LZMAError, tarfile.TarError) as e:
                if getattr(e, "errno", None) or not out.tell():
                    raise
                why = e
        return tmp, why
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
                        if not (i.compress_type == zipfile.ZIP_DEFLATED and native.lib._unzip(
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
                    why = None
                    try:
                        t.fileobj.fileobj.left = i.size + _Names.left
                        got, why = before_damage(t.extractfile(i))
                    except Unreadable as e:
                        got = e
                    yield i.name, got
                    if why:
                        raise why
    else:
        op = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[what]
        with op(path, "rb") as src:
            got, why = before_damage(src)
            yield None, got
            if why:
                raise why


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


def rows_of(kind, path, name):
    """(set, row) of a file whose reader is in rust/fusion_rs/src/files: it can stay in this process."""
    n = 0
    try:
        for rows in native.lib._file_rows(kind, path, name):
            yield from rows
            n += len(rows)
            if n >= HELPER_ROWS:
                raise Unreadable(f"it holds more than {HELPER_ROWS:,} rows: Intact read the first ones only")
    except Exception:
        raise
    except BaseException as e:
        if type(e).__name__ != "PanicException":
            raise
        raise Damaged(f"the file is damaged or not complete ({e})") from e


# These only pass on what the Velociraptor program gives, which is a process of its own.
_DIRECT = {_evtx, _registry, _prefetch, _recycled, _lnk, _ese, _pst, _journal}


def parts(path, name, workdir, *, helper, stopped=lambda: False, room=lambda n: None, _depth=0, _state=None):
    """Every file in `path`: itself, or what is inside when it is an archive or a mail."""
    from . import file_types
    name = plain(name)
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
            yield Part(name, kind, None, note=f"the archive is damaged: the data after this point is missing ({e})",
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
        yield Part(name, kind, path, sets=rows_of(kind, path, name) if fn is None else fn(path, name) if fn in _DIRECT else helper.rows(kind, path, name),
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
