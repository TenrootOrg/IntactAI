"""What a file added to External data is, from its content, and which reader takes it.

The page sends the first bytes of each file (and the end of a zip, where its list of
names is) before it uploads anything, so a folder with thousands of files costs a few
small requests and only what a reader knows is sent. No model is asked: a log is a log
when external_logs' own reader finds rows in it that can join a case.
"""
from __future__ import annotations

import bz2
import lzma
import re
import struct
import zlib

from . import chat_files, external_logs, log_store, native

# (bytes at the start, what it is: a type of file_readers.READERS, or one that _WHERE explains)
_MAGIC = (
    (b"\xd4\xc3\xb2\xa1", "network capture"), (b"\xa1\xb2\xc3\xd4", "network capture"),
    (b"\x4d\x3c\xb2\xa1", "network capture"), (b"\xa1\xb2\x3c\x4d", "network capture"),
    (b"\x0a\x0d\x0d\x0a", "network capture"),
    (b"ElfFile\x00", "Windows event log"), (b"regf", "Windows registry file"),
    (b"MAM\x04", "Windows prefetch file"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut"),
    (b"FILE0\x00", "NTFS file table"), (b"FILE*\x00", "NTFS file table"),
    (b"!BDN", "Outlook data file"), (b"LPKSHHRH", "Linux journal"), (b"bplist00", "property list"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"PAGEDU", "memory"), (b"EMiL", "memory"), (b"hibr", "memory"), (b"HIBR", "memory"),
    (b"EVF\x09", "disk image"), (b"KDMV", "disk image"), (b"vhdxfile", "disk image"),
    (b"conectix", "disk image"), (b"QFI\xfb", "disk image"),
    (b"MZ", "program"), (b"\x7fELF", "program"), (b"\xcf\xfa\xed\xfe", "program"), (b"\xca\xfe\xba\xbe", "program"),
    (b"%PDF-", "PDF document"), (b"\xd0\xcf\x11\xe0", "Office document"),
    (b"\x89PNG", "picture"), (b"\xff\xd8\xff", "picture"), (b"GIF8", "picture"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"Rar!", "RAR archive"), (b"\x28\xb5\x2f\xfd", "Zstandard archive"),
    (b"\xfd7zXZ\x00", "archive"), (b"BZh", "archive"),
)
_MEMORY_EXT = (".raw", ".mem", ".vmem", ".dmp", ".lime", ".img", ".bin")
_SKIP_DIR = re.compile(r"(^|[/\\])(\.git|node_modules|__MACOSX|__pycache__)[/\\]")
_HISTORY = re.compile(r"(^|[/\\])(\.?\w*_history|consolehost_history\.txt|fish_history)$", re.I)
# What a machine starts by itself: cron, systemd, launch scripts.
# The task itself: an event about a new task (4698) quotes the whole task too
_TASK = re.compile(r"(<\?xml[^>]*>\s*)?(<!--.*?-->\s*)?<Task\b[^>]*schemas\.microsoft\.com/windows/2004/02/mit/task", re.S)
_AUTOSTART = re.compile(r"(^|[/\\])(crontab|anacrontab|rc\.local|cron\.(d|daily|hourly|weekly|monthly)[/\\][^/\\]+"
                        r"|(spool[/\\]cron|crontabs)[/\\](.*[/\\])?[^/\\]+|[^/\\]+\.service)$", re.I)
_SCRIPT = re.compile(r"\.(ps[md]?1|bat|cmd|sh|bash)$", re.I)
_SYSTEM = {".ds_store", "thumbs.db", "desktop.ini", ".gitattributes", ".gitignore"}
# A name at the root of the zip: right after a directory entry's or a file's fixed header.
_ROOT = rb"(?:PK\x01\x02.{42}|PK\x03\x04.{26})"
_COLLECTION = re.compile(_ROOT + rb"data\.zip|collection_context\.json", re.S)
_ISO = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?")
_EVENT_XML = re.compile(r"<Event[\s>]")
_TIMED = re.compile(r"^\W{0,3}(?:[A-Z][a-z]{2} )?(?:[A-Z][a-z]{2} +\d{1,2}(?: \d{4})?|\d{4}[/.-]\d{2}[/.-]\d{2}"
                    r"|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4})[ T,]+\d{1,2}:\d{2}")
_KAPE = re.compile(rb"C(?:%3A)?[/\\](?:(?:Windows|Users|ProgramData)[/\\]|\$)")
_DISK_IN_ZIP = re.compile(rb"\.(?:e01|vmdk|vhdx?|qcow2|vdi)\b", re.I)
_MEMORY_IN_ZIP = re.compile(rb"\.(?:mem|vmem|lime)\b|memory[^/\x00]{0,40}\.(?:raw|dmp)\b", re.I)
_MAIL_HEAD = re.compile(r"\A(?:[A-Za-z][\w-]{1,60}:[^\n]*\n(?:[ \t][^\n]*\n)*){3,}")
_MAIL_NAMES = re.compile(r"^(from|to|subject|date|received|message-id|mime-version|return-path|delivered-to):", re.I | re.M)

# The few types Intact does not read here, and where they go.
_WHERE = {
    "memory": "memory dump: add it on the Volatile Memory page",
    "disk image": "disk image: Intact does not read disk images",
    **{f"{x} archive": f"{x} archive: extract it, then add the folder" for x in ("7-Zip", "RAR", "Zstandard")},
}


def _no(kind, what=None) -> dict:
    return {"kind": "skip", "type": kind, "why": what or _WHERE.get(kind) or f"{kind}: not evidence"}


def _yes(what) -> dict:
    return {"kind": "log", "type": what}


def archive_of(head) -> str | None:
    """How an archive is packed: zip, tar (compressed or not), gzip, bzip2, xz."""
    if head[:2] == b"PK":
        return "zip"
    how, first = None, head
    for sig, name, make in ((b"\x1f\x8b", "gzip", lambda: zlib.decompressobj(31)), (b"BZh", "bzip2", bz2.BZ2Decompressor),
                            (b"\xfd7zXZ\x00", "xz", lzma.LZMADecompressor)):
        if head.startswith(sig):
            how = name
            try:
                first = make().decompress(head, 1 << 16)
            except (zlib.error, OSError, EOFError, lzma.LZMAError):
                return None
    return "tar" if first[257:262] == b"ustar" else how


def identify(name, size, head, tail=b"") -> dict:
    """{"kind": "log" | "velociraptor" | "skip", "type", "why" (skip only)}. "log" is
    everything the case reads: a log, or a type of file_readers.READERS."""
    head, tail = bytes(head or b""), bytes(tail or b"")
    base = re.split(r"[/\\]", str(name or ""))[-1].lower()
    if base in _SYSTEM or base.startswith("._") or _SKIP_DIR.search(str(name or "")):
        return _no("system file")
    if not size or not head:
        return _no("empty file", "the file is empty")
    if head[:4] == b"PK\x03\x04":
        return _zip(head, tail)
    if head[:2] == b"\x1f\x8b":
        try:
            inner = zlib.decompressobj(31).decompress(head, 1 << 18)
        except zlib.error:
            return _no("archive", "the .gz file is damaged")
        text = chat_files._text(inner)
        # A packed log is read as it is; a packed tar, event log, database ... is opened first.
        if inner[257:262] == b"ustar" or text is None or any(inner.startswith(sig) for sig, _ in _MAGIC):
            return _yes("archive")
        head, base = inner, re.sub(r"\.gz$", "", base)
    elif head[257:262] == b"ustar":
        return _yes("archive")
    what = next((w for sig, w in _MAGIC if head.startswith(sig)), None)
    if what == "program" and chat_files._text(head) is not None:
        what = None                                         # a text that starts with "MZ"
    if head[:4] == b"{\\rt":                                 # Word also opens a damaged "{\rtf1"
        what = "rich text"
    if head[4:8] == b"SCCA":                                # Windows 8 and older: not compressed
        what = "Windows prefetch file"
    if head[4:8] == b"\xef\xcd\xab\x89":
        what = "Windows ESE database"
    elif re.match(r"\$i[0-9a-z]{6}(\.|$)", base) and head[:8] in (b"\1" + b"\0" * 7, b"\2" + b"\0" * 7):
        what = "recycle bin record"
    elif re.search(r"(^|[:_]|%3a)\$j$", base) and size >= 4096:
        what = "NTFS change journal"
    elif re.match(r"[uwb]tmp([.-]|$)", base) and not size % 384:
        what = "Linux logon records"
    if what == "memory" and size < 64 << 20:                # a crash dump of one program or driver
        what = "binary file"
    if what in _WHERE:
        return _no(what)
    if what:
        return _yes(what)
    text = chat_files._text(head)
    if text is None:
        if base.endswith(_MEMORY_EXT) and size >= 256 << 20:
            return _no("memory")
        return _yes("binary file")
    start = text.lstrip("\ufeff \r\n\t")
    if start[:11] == "-----BEGIN ":
        return _yes("certificate or key")
    if "<!DOCTYPE plist" in start[:400] or "<plist" in start[:400]:
        return _yes("property list")
    mail = _MAIL_HEAD.match(re.sub(r"\AFrom [^\n]*\n", "", start))
    if mail and len({x.lower() for x in _MAIL_NAMES.findall(mail[0])}) >= 3:
        return _yes("mailbox" if start.startswith("From ") else "e-mail")
    if _HISTORY.search(str(name or "")):
        return _yes("shell history")
    if _AUTOSTART.search(str(name or "")) or _TASK.match(start):
        return _yes("autostart file")
    if _SCRIPT.search(base):
        return _yes("script")
    if start[:1] == "<" and _EVENT_XML.search(start[:2000]):
        return _yes("log")                                  # Event Viewer saves all its events on one line, which can be very long
    cut = len(head) < size or len(head) >= 1 << 18          # possibly in the middle of a line
    if cut:
        text = text[:text.rfind("\n") + 1] or text
    return _yes("log" if _has_log_rows(text, base, cut) else "text")


def zip_files(tail) -> tuple:
    """([(name, packed size, full size)], how many files the zip has), from the zip's own list
    of files. `tail` can hold only the end of a long list."""
    end = tail.rfind(b"PK\x05\x06")
    if end < 0 or end + 22 > len(tail):
        return [], 0
    size, out = struct.unpack_from("<I", tail, end + 12)[0], []
    at = max(0, end - size)
    if at == 0 and size > end:                             # the list starts before what was sent
        at = tail.find(b"PK\x01\x02")
    while 0 <= at and tail[at:at + 4] == b"PK\x01\x02" and at + 46 <= end:
        packed, full, n, x, c = struct.unpack_from("<IIHHH", tail, at + 20)
        out.append((tail[at + 46:at + 46 + n], packed, full))
        at += 46 + n + x + c
    return out, max(len(out), struct.unpack_from("<H", tail, end + 10)[0])


def _zip(head, tail) -> dict:
    names = head + tail
    # A file stored inside has names of its own: the zip's list comes first.
    own = [n for n, _, _ in zip_files(tail)[0]]
    if own:
        names = b"\0" + b"\0".join(own) + b"\0"
    if b"hunt_info.json" in names:
        return {"kind": "velociraptor" if b"/collection_context.json" in names else "log", "type": "Velociraptor hunt"}
    if _COLLECTION.search(head) or _COLLECTION.search(tail):
        return {"kind": "velociraptor", "type": "Velociraptor collection"}
    if (b"\0[Content_Types].xml\0" if own else b"[Content_Types].xml") in names or b"mimetypeapplication/vnd.oasis" in head[:120]:
        return _yes("spreadsheet or document")
    if _KAPE.search(names):
        return _yes("KAPE collection")
    for kind, rx in (("disk image", _DISK_IN_ZIP), ("memory", _MEMORY_IN_ZIP)):
        if rx.search(names):
            return _no(kind)
    return _yes("archive")


def _has_log_rows(text, base, cut=False) -> bool:
    """The log reader's own test on the start of the file. Free text (sshd, a product's
    own format) has no columns: it is a log when its lines start with a time."""
    text = log_store.lines(text)
    s, doc = text.lstrip(), False
    one = s[:1] in ("{", "[") and native.lib._one_json_document(text)
    if s[:1] == "{" or one:
        # Cut in the middle of the document: its first complete records say enough.
        doc = True
        if one:
            first = native.lib._first_records(text)
            if first is None and cut:
                # Not one complete record in 64 KB: a log of large records, if it has a time.
                return bool(_ISO.search(text))
            text = first or text                           # None: the document is one event, saved on many lines
    else:
        # The CSV reader crawls on a line of 20,000 characters (a script on one line).
        text = "\n".join(ln for ln in text.splitlines() if len(ln) <= 20_000)
        if not text.strip():
            return False
    fmt, rows, _ = external_logs.read(text)
    rows = rows[:300]
    if rows:
        out = external_logs.normalize(rows, external_logs.detect_columns(rows))
        timed = sum(1 for r in out if r["n"].get("ts")) >= 0.5 * len(out)
        # A settings file can name hosts and accounts. A log also says when, or how bad, or
        # has a record on each line (a Splunk or a scanner export can leave the time out).
        if external_logs.recognized(out) and (timed or fmt not in ("json", "kv", "colon-kv", "space")
                                              or any(r["n"].get("severity") for r in out)):
            return True
        if timed and fmt not in ("", "space"):
            return True
        if fmt in ("csv", "tsv"):                           # a table of a business system: no time, no name that a log has
            _, s = external_logs._read_piece("", "", "\n".join(text.splitlines()[:60]), lambda *a: None, use_model=False, quiet=True)
            if s.get("format") == fmt and s.get("via") == "parser":
                return True
    if doc:
        return False
    lines = [ln for ln in text.splitlines()[:60] if ln.strip()]
    return bool(lines) and (
        sum(1 for ln in lines if native.lib._times(ln)[4] or chat_files._TS_LEAD.match(ln) or _TIMED.match(ln))
        >= 0.5 * len(lines) or base.endswith((".log", ".cef", ".leef", ".syslog")))
