"""Do the files fit on the disk? Asked before External data and the case chat send them, and
again when each one arrives. The reader looked only while it wrote (external_logs._room), so
a log that did not fit was refused after its whole upload and up to hours of reading."""
import os
import shutil
import threading
import zlib

from . import file_types

ROOT = "/data/downloads"                 # where the rows are kept; uploads are on the same disk
# Rows are kept as text beside the record they came from: 1.0 to 1.63 times the log's own
# size, measured on Windows, Sysmon and Entra ID exports (2026-12-27).
STORED = 1.7
# Intact keeps the first 2 million rows of a log (external_logs.MAX_ROWS) and those with a detection. 16 million rows,
# 16 GB of text, took 5.4 GB (2026-12-27); the rest is for the largest file inside, which is unpacked while it is read.
MOST = 12 * 10**9
PACKED = 30                              # times larger when unpacked, where the file does not say it: .bz2, .xz, a .gz in a .zip
HEAD, TAIL = 1 << 20, 256 << 10          # what a file is judged by: its first and last bytes
_reading: dict = {}                      # run id -> bytes it will need: files added but not read yet
_lock = threading.Lock()


def keep(total) -> int:
    """Free space that stays free: Elasticsearch goes read-only on a disk that is 95% full."""
    return max(2 << 30, total // 20)


def _unpacked(size, head, tail) -> int:
    """The size of a .gz when it is unpacked. Its last 4 bytes say it, but only up to 4 GB (a
    5 GB log says 0.9): the start of the file says how many times 4 GB to add. That alone is
    too rough: the first 64 KB of one log packed twice as well as the rest."""
    z = zlib.decompressobj(31)
    try:
        out = len(z.decompress(head, 64 << 20))
    except zlib.error:                                     # damaged further on: the reader says so
        return size * PACKED
    about = size * out // max(1, len(head) - len(z.unconsumed_tail) - len(z.unused_data))
    if len(tail) < 4:
        return about
    last = int.from_bytes(tail[-4:], "little")
    could = (last + (i << 32) for i in range((about >> 31) + 1))
    return min((c for c in could if about * .3 < c < about * 1.6), default=about)


def needs(name, size, head, tail=b"") -> int:
    """About how many bytes the file takes: its own copy and, when it is read, its rows."""
    what = file_types.identify(name, size, head, tail)
    if what["kind"] == "skip":
        return size
    text = size
    if head[:2] == b"\x1f\x8b":
        text = _unpacked(size, head, tail)
    elif head[:4] == b"PK\x03\x04":
        files, total = file_types.zip_files(tail)
        seen = sum(max(full, packed * PACKED if n.lower().endswith(b".gz") else 0) for n, packed, full in files)
        text = seen * total // len(files) if files else size * PACKED
    elif head.startswith((b"BZh", b"\xfd7zXZ")):
        text = size * PACKED
    return int(size + (text if what["kind"] == "velociraptor" else min(text * STORED, MOST)))


def _ends(path) -> tuple:
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(HEAD)
        f.seek(max(0, size - TAIL))
        return size, head, f.read()


def needs_of(path, name) -> int:
    return needs(name, *_ends(path))


def text_of(path) -> int:
    """How many bytes of text a log holds: of a .gz, when it is unpacked."""
    size, head, tail = _ends(path)
    try:
        return _unpacked(size, head, tail) if head[:2] == b"\x1f\x8b" else size
    except zlib.error:
        return size


def reading(run_id, need=None):
    """A file waits to be read (or, with no `need`, is read): its space is spoken for."""
    with _lock:
        if need is None:
            _reading.pop(run_id, None)
        else:
            _reading[run_id] = need


def _waiting() -> int:
    with _lock:
        todo = dict(_reading)
    left = 0
    for rid, need in todo.items():
        for folder, _, names in os.walk(os.path.join(ROOT, rid)):
            for n in names:
                try:
                    need -= os.path.getsize(os.path.join(folder, n))
                except OSError:                            # moved or deleted while we look
                    pass
        left += max(0, need)
    return left


def disk() -> dict | None:
    """What the page needs for its error and its warning. None: the disk cannot be read."""
    from services.data_location import WARN_PCT
    try:
        u = shutil.disk_usage(ROOT)
    except OSError:
        return None
    return {"total": u.total, "used": u.used, "free": u.free, "waiting": _waiting(), "keep": keep(u.total),
            "warn_pct": WARN_PCT}


def refusal(path, name) -> str:
    """Why a file that is on the server already cannot be read, or ""."""
    d = disk()
    if not d:
        return ""
    need, room = needs_of(path, name) - os.path.getsize(path), d["free"] - d["waiting"] - d["keep"]
    if need <= room:
        return ""
    gb = 1 << 30
    return (f"there is not enough disk space on the Intact server. The file needs approximately {need / gb:.1f} GB more, "
            f"and Intact can use {max(0, room) / gb:.1f} GB. Delete old data in Settings, then add the file again")
