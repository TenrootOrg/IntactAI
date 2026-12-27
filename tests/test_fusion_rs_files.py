"""The files of External data: Rust and Python give the same pieces, text and rows, and fail in
the same way. The inputs: every file of the existing tests, made-up files (also damaged and cut ones),
and (FUSION_RS_TEXTS=<folder of log files>) real logs."""
import csv
import glob
import gzip
import importlib
import io
import ipaddress
import json
import os
import random
import struct
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
from services.fusion import external_logs as X, file_readers as R  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None

os.environ["INTACT_FUSION_RUST"] = "0"                     # the Python side is Python; Rust is called by name
RND = random.Random(5)
TIMES = int(os.environ.get("FUSION_RS_TIMES") or 1)            # more made-up files
KINDS = {"binary file": R._strings, "NTFS change journal": R._usn, "NTFS file table": R._mft, "Linux logon records": R._utmp, "network capture": R._capture}
PIECES, READ_TEXT, READABLE, FOR_MODEL, HELPER = X.pieces, X.read_text, R.readable, R.for_model, R.Helper.rows
SUITES = ("test_file_readers", "test_folder_upload", "test_external_logs", "test_hunt_download", "test_storage_check", "test_part_workers")


def pick(*l):
    return RND.choice(l)


def is_header(line, delimiter):
    return X._is_header(next(csv.reader([line], delimiter=delimiter)))


def all_of(it):
    """What an iterator gives, and how it ends. The text of an error counts where the page shows it."""
    out = []
    try:
        for x in it():
            out.append(x)
    except Exception as e:                                 # noqa: BLE001 -- it is compared
        return out, type(e).__name__, str(e) if isinstance(e, (ValueError, EOFError, gzip.BadGzipFile)) else ""
    return out, "", ""


def rust_rows(kind, path, name):
    return (x for batch in rs._file_rows(kind, path, name) for x in batch)


def short(x):
    return repr(x)[:300]


def first_difference(want, got):
    if want[1:] != got[1:]:
        return f"ends with {short(want[1:])} / {short(got[1:])} after {len(want[0])} / {len(got[0])}"
    if len(want[0]) != len(got[0]):
        return f"{len(want[0])} / {len(got[0])} parts"
    for i, (a, b) in enumerate(zip(want[0], got[0])):
        if a != b or json.dumps(a) != json.dumps(b):
            at = next((k for k, (x, y) in enumerate(zip(str(a), str(b))) if x != y), 0)
            return f"part {i} at {at}: {short(str(a)[max(0, at - 40):])} / {short(str(b)[max(0, at - 40):])}"
    return None


def pieces_differ(path, size, bomb=None):
    return first_difference(all_of(lambda: PIECES(path, size)),
                            all_of(lambda: rs._pieces(path, size or X.PIECE_CHARS, X.read, is_header, bomb or (R.BOMB_FROM, R.BOMB_RATIO))))


def text_differs(path, limit=None):
    return first_difference(all_of(lambda: [READ_TEXT(path, limit)]), all_of(lambda: [rs._read_text(path, limit)]))


def readable_differs(path):
    return first_difference(all_of(lambda: READABLE(path)), all_of(lambda: rs._readable(path, X.read, is_header)))


def rows_differ(kind, path, name):
    # Tuples: JSON writes them as lists.
    want = all_of(lambda: KINDS[kind](path, name))
    got = all_of(lambda: rust_rows(kind, path, name))
    if want[1] in ("error", "IndexError", "struct.error"):
        want, got = (*want[:2], ""), (*got[:2], "")
    return first_difference(want, got)


# -- made-up files --------------------------------------------------------------------------
WORDS = ["a", "login", "10.0.0.5", "2026-12-07T10:00:00Z", "é", "שלום", "привет", "مرحبا", "\u2028", "\x85", "\x1d", "\0", "\r", "\t", "😀", "ſ", '"', "\\", "\ufffd", "x" * 90,
         "host", "=", ",", ";", "|", "#", "  ", "-", "\x1c", "ñandú", "Ελλάδα", "日本"]


def words(n=6):
    return "".join(pick(*WORDS) for _ in range(RND.randint(0, n)))


def record(d=0):
    return {pick("id", "time", "user", "src", words(2)): pick(1, -2.5, None, True, words(), 10 ** 30, [], {}, float("nan"), [1, "a"], {"a": {"b": [{}]}}) if d > 1 or RND.random() < .7
            else record(d + 1) for _ in range(RND.randint(0, 5))}


def json_text():
    recs = [record() for _ in range(RND.randint(0, 60))]
    how = dict(ensure_ascii=pick(True, False), indent=pick(None, None, 1))
    s = pick(lambda: json.dumps(recs, **how), lambda: json.dumps({"took": 3, "value": recs, "next": "x" * pick(1, 9, 90)}, **how), lambda: json.dumps({"hits": {"total": 1, "hits": recs}}, **how),
             lambda: json.dumps({"a": recs, "n": "y" * 70, "b": recs[::-1]}, **how), lambda: "\n".join(json.dumps(r) for r in recs), lambda: "\n".join(json.dumps([r]) for r in recs),
             lambda: json.dumps(record(), **how), lambda: "[" + ",\n ".join(json.dumps(r) for r in recs), lambda: '{"Impact":-,"a":1}\n' + "\n".join(json.dumps(r) for r in recs))()
    return pick("", "", "\n ", "\u2028") + s + pick("", "", "\n", "  x")


def table_text():
    d, out = pick(",", "\t", ";", "|"), []
    head = pick(["time", "src_ip", "user", "action"], ["Date", "Host", "User"], ["a", "b", "c"])

    def cell(i):
        return pick(f"2026-12-07 10:00:{i % 60:02d}", f"10.0.0.{i % 250}", "dana", '"a ""b"" c"', '"two\nlines"', '"x,y;z"', "", 'odd"', "é")
    for i in range(RND.randint(1, 80)):
        out.append(d.join(head) if i == 0 or RND.random() < .06 else d.join(["time", "dst_ip", "bytes", "url"]) if RND.random() < .03 else d.join(cell(i) for _ in head))
    return pick("", "\n", "#x\n") + pick("\n", "\n", "\r\n").join(out) + pick("", "\n")


def other_text():
    n = RND.randint(1, 50)
    t = [f"12/7/2026 10:{i % 60:02d}:00 AM" for i in range(n)]
    return pick(
        lambda: "".join(f"{x}\nLogName=Security\nEventCode=46{i % 90:02d}\nMessage={words()}\n" for i, x in enumerate(t)),
        lambda: "<Events>" + "".join(f'<Event xmlns="x"><System><EventID>{i}</EventID></System><EventData><Data Name="a">{i}</Data></EventData></Event>' for i in range(n)) + pick("</Events>", "\n</Events>\n", "", "<Event"),
        lambda: "".join(pick("#Fields: date time c-ip\n", "#Fields: date time s-ip cs-uri\n", "#fields\tts\tuid\n", "# FIELDS \nx\n") if i % 9 == 0 else f"2026-12-07 10:00:{i % 60:02d} 10.0.0.{i}\n" for i in range(n)),
        lambda: "".join(f"2026-12-07T10:00:{i % 60:02d}Z host=web1 user=dana src=203.0.113.50 msg={words()}\n" for i in range(n)),
        lambda: "".join(f"Dec  7 10:00:{i % 60:02d} web1 sshd[{i}]: Failed password for root from 10.0.0.{i}{pick('', words())}\n" for i in range(n)),
        lambda: "".join(words(20) + pick("\n", "\r\n", " ") for _ in range(n)), lambda: pick("", "\n", "a", "{", "[", '"', " " * 40, "[" * 1200, "x" * 9000))()


def encoded(s):
    enc = pick("utf-8", "utf-8", "utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "cp1255", "cp1251", "cp1256", "cp1252", "utf-16-be-bom")
    b = b"\xfe\xff" + s.encode("utf-16-be") if enc == "utf-16-be-bom" else s.encode(enc, "replace")
    if RND.random() < .15:
        b = damaged(b)
    return b


def damaged(b):
    b = bytearray(b)
    for _ in range(RND.randint(1, 4)):
        if b:
            i = RND.randrange(len(b))
            pick(lambda: b.__setitem__(i, RND.randrange(256)), lambda: b.__delitem__(slice(i, i + pick(1, 3, 40))), lambda: b.__delitem__(slice(i, None)) if RND.random() < .4 else None,
                 lambda: b.__setitem__(slice(i, i), RND.randbytes(pick(1, 2, 9))))()
    return bytes(b)


def packed(b):
    if RND.random() < .6:
        return b
    k = RND.randint(0, len(b))
    z = pick(lambda: gzip.compress(b), lambda: gzip.compress(b[:k]) + gzip.compress(b[k:]), lambda: gzip.compress(b) + b"\0" * pick(1, 700), lambda: gzip.compress(b) + b"junk")()
    if RND.random() < .1:                                  # the head's other fields
        z = z[:3] + b"\x1e" + z[4:10] + b"\x03\x00abc" + b"name\0" + b"note\0" + b"\1\2" + z[10:]
    return damaged(z) if RND.random() < .3 else z


FT = 134_000_000_000_000_000


def usn():
    out = [b"\0" * pick(0, 4096, 9000, 24)]
    for i in range(RND.randint(1, 200)):
        name, v = words(3).encode("utf-16-le"), pick(2, 2, 3)
        ids = struct.pack("<QQ", 5 << 48 | i, 7) if v == 2 else struct.pack("<QQQQ", i, 0, 7 << 48 | 9, 0)
        body = ids + struct.pack("<QQIIIIHH", i, pick(FT + i * 10 ** 7, FT, 5), pick(1, 0x100, 0x80000200, 0x3102, 1 << 30, 0), 0, 0, 0, len(name), 8 + len(ids) + 36) + name
        ln = 8 + len(body) + -(8 + len(body)) % 8
        out.append((struct.pack("<IHH", ln, v, 0) + body).ljust(ln, b"\0") + b"\0" * pick(0, 0, 0, 8, 4096))
    return b"".join(out)


def mft():
    size = pick(1024, 1024, 4096)

    def attr(kind, data, stream="", far=False):
        s = stream.encode("utf-16-le")
        at = 24 + len(s) + -len(s) % 8
        n = at + len(data) + -(at + len(data)) % 8
        if far:
            return struct.pack("<IIBBHHH", kind, 64 + len(s) + -len(s) % 8, 1, len(stream), 64, 0, 0).ljust(48, b"\0") + struct.pack("<QQ", RND.getrandbits(pick(20, 64)), 9) + s.ljust(len(s) + -len(s) % 8, b"\0")
        return (struct.pack("<IIBBHHHIHH", kind, n, 0, len(stream), 24, 0, 0, len(data), at, 0) + s).ljust(at, b"\0") + data.ljust(n - at, b"\0")
    recs = []
    count = pick(9, 40, 300)
    for i in range(count):
        if i in (3, 4) or RND.random() < .05:
            recs.append(b"\0" * size)
            continue
        name = ("." if i == 5 else pick("Users", "evil.exe", "a" * 200, "é😀", "b" * RND.randint(1, 60))).encode("utf-16-le")
        folder = i == 5 or RND.random() < .5
        parent = 5 if i == 5 else RND.randrange(count + 3) | RND.randrange(3) << 48
        t = [FT + RND.randrange(10 ** 12) for _ in range(4)]
        body = attr(0x10, struct.pack("<QQQQ", *t) + b"\0" * 16) if RND.random() < .95 else b""
        for kind in pick((1,), (1,), (2, 1), (1, 2), ()):
            body += attr(0x30, struct.pack("<QQQQQ", parent, *pick(t, t[::-1])) + b"\0" * 24 + bytes([len(name) // 2, kind]) + name)
        body += pick(b"", attr(0x80, b"MZ"), attr(0x80, b"", far=True), attr(0x80, b"x", "s1") + attr(0x80, b"y" * 9, "other", far=True))
        if RND.random() < .2:
            body += attr(0x80, b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=http://b/ x\r\nHostUrl=http://203.0.113.66/x.exe\r\n", "Zone.Identifier")
        n = size // 512 + 1
        rec = bytearray((b"FILE" + struct.pack("<HHQHHHHII", 48, n, 0, 1, 1, 48 + 2 * n + -(48 + 2 * n) % 8, RND.randrange(2) | folder << 1, 0, size)).ljust(48 + 2 * n + -(48 + 2 * n) % 8, b"\0")
                        + body + b"\xff\xff\xff\xff" + b"\0" * 4).ljust(size, b"\0")[:size]
        for k in range(1, n):
            rec[48 + 2 * k:50 + 2 * k] = rec[k * 512 - 2:k * 512]
            rec[k * 512 - 2:k * 512] = b"\1\0"
        recs.append(bytes(rec))
    return b"".join(recs)


def utmp():
    return b"".join(struct.pack("<ii32s4s32s256s", pick(0, 1, 2, 5, 6, 7, 7, 8, 9), RND.randint(-5, 99999), words(2).encode()[:32], b"ts", words(2).encode()[:32], words(3).encode()[:256])
                    + b"\0" * 8 + struct.pack("<ii", pick(0, -1, 1796637600, RND.getrandbits(31)), 0) + pick(b"\0" * 16, bytes([10, 0, 0, 5]) + b"\0" * 12, RND.randbytes(16)) + b"\0" * 20
                    for _ in range(RND.randint(1, 60))) + b"\0" * pick(0, 0, 100)


def dns_packet(name, answer):
    q = b"".join(bytes([len(p)]) + p for p in name.encode().split(b".")) + b"\0"
    rr = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", t, 1, 60, len(d)) + d for t, d in (
        (1, b"\1\2\3\4"), (28, RND.randbytes(16)), (5, b"\3www\xc0\x0c"), (16, b"\5hello"), (1, b"\1\2"), (6, b"xx"))[:RND.randint(0, 6)])
    return struct.pack("!HHHHHH", RND.randint(1, 4), pick(0x8180, 0x8183, 0x8185, 0x8187) if answer else pick(0x100, 0x140, 0x900), pick(1, 1, 1, 1, 2), rr.count(b"\xc0\x0c") if answer else 0, 0, 0) \
        + q + struct.pack("!HH", pick(1, 28, 16, 99), 1) + (rr if answer else b"")


def hello(name):
    n = name.encode()
    ext = pick(b"", struct.pack("!HH", 10, 2) + b"ab") + pick(b"", struct.pack("!HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n)
    body = b"\3\3" + b"r" * 32 + b"\4sess" + b"\0\4\1\2\3\4" + b"\1\0" + struct.pack("!H", len(ext)) + ext
    return b"\x16\3\1" + struct.pack("!H", len(body) + 4) + b"\1\0" + struct.pack("!H", len(body)) + body


def capture():
    link, hosts = pick(1, 1, 1, 113, 276, 0, 101, 147), [bytes([10, 0, 0, i]) for i in range(1, 5)]
    six = [bytes([0x20, 1]) + b"\0" * pick(6, 13) + RND.randbytes(1) for _ in range(3)] + [b"\0" * 15 + b"\1", b"\0" * 10 + b"\xff\xff\1\2\3\4"]
    six = [a.ljust(16, b"\0")[:16] for a in six]
    packets, t = [], 1_796_637_600.0
    for _ in range(RND.randint(1, 150)):
        t += RND.random() * pick(.001, 1, 50, -1)
        v6 = RND.random() < .25
        a, b = RND.choice(six if v6 else hosts), RND.choice(six if v6 else hosts)
        sp, dp = pick((50001, 80), (80, 50001), (50001, 443), (5353, 53), (53, 5353), (4000, 22))
        proto = 17 if 53 in (sp, dp) else pick(6, 6, 6, 1, 47)
        data = {80: b"GET /p.exe HTTP/1.1\r\nHost: evil-login.net\r\nUser-Agent:  x\xe9\r\nReferer: \r\nX\xe9-y: z\r\n\r\n", 443: hello("a.b"), 53: dns_packet(pick("a.com", "b.net"), dp != 53),
                50001: b"HTTP/1.1 200 OK\r\ncontent-type: " + pick(b"text/html; x", b" ", b"") + b"\r\n\r\n", 5353: dns_packet("a.com", True)}.get(dp, b"SSH-2.0")
        data = pick(data, data, b"", data[:RND.randint(0, len(data))])
        seg = struct.pack("!HHIIBBHHH", sp, dp, 1, 1, pick(0x50, 0x60), pick(0x18, 2, 0x12, 4, 0x11), 8192, 0, 0) + data if proto == 6 else struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
        ip = struct.pack("!IHBB", 6 << 28, len(seg), 58 if proto == 1 else proto, 64) + a + b + seg if v6 else \
            struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, pick(0, 0, 0, 0x4000, 5), 64, proto, 0, a, b) + seg
        kind = b"\x86\xdd" if v6 else b"\x08\0"
        fr = {1: b"\0" * 12 + pick(b"", b"\x81\0\0\7") + kind, 113: b"\0" * 14 + kind, 276: kind + b"\0" * 18, 0: b"\2\0\0\0"}.get(link, b"") + ip
        packets.append((t, pick(fr, fr, fr, fr, fr[:RND.randint(0, len(fr))]) + pick(b"", b"\0" * 6)))
    o, nano = pick("<", ">"), pick(False, True)
    if RND.random() < .5:
        return struct.pack(o + "IHHiIII", 0xa1b23c4d if nano else 0xa1b2c3d4, 2, 4, 0, 0, 65535, link) + b"".join(
            struct.pack(o + "IIII", max(0, int(t)), int(t % 1 * (1e9 if nano else 1e6)), len(f), len(f)) + f for t, f in packets)

    def block(kind, b):
        b += b"\0" * (-len(b) % 4)
        return struct.pack(o + "II", kind, len(b) + 12) + b + struct.pack(o + "I", len(b) + 12)
    res, per = pick((None, 1e6), (6, 1e6), (9, 1e9), (0x80 | 20, 2 ** 20), (3, 1e3))
    out = block(0x0A0D0D0A, struct.pack(o + "IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack(o + "HHI", link, 0, 0) + pick(b"", struct.pack(o + "HH", 2, 3) + b"eth\0")
                                                                                + (struct.pack(o + "HHB3x", 9, 1, res) if res else b"") + b"\0" * 4)
    for t, f in packets:
        n = int(t * per)
        out += block(6, struct.pack(o + "IIIII", pick(0, 0, 0, 0, 0, 0, 1), n >> 32 & 0xFFFFFFFF, n & 0xFFFFFFFF, len(f), len(f)) + f) + pick(b"", b"", block(5, b"stat"))
    return out


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Files(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = t.name

    def file(self, data, name="f"):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def none_differ(self, bad, n):
        print(f"{self.id().rpartition('.')[2]}: {n} compared, {len(bad)} differ")
        self.assertFalse(bad, f"{len(bad)} of {n}\n" + "\n".join(map(str, bad[:6])))

    def test_encodings(self):
        bad, n = [], 6000
        for i in range(n):
            b = pick(lambda: RND.randbytes(RND.randint(0, 60)), lambda: encoded(words(60)), lambda: bytes(pick(0, 65, 200, 0xe5, 0xc1, 0xfb) for _ in range(40)))()
            if rs._encoding_of(b) != X.encoding_of(b):
                bad.append((b[:60], X.encoding_of(b), rs._encoding_of(b)))
        self.none_differ(bad, n)

    def test_made_up_logs(self):
        bad, n, seen = [], 600 * TIMES, set()
        for i in range(n):
            s = pick(json_text, json_text, table_text, other_text)()
            b = packed(encoded(s))
            p = self.file(b)
            size = pick(1, 7, 60, 300, 1000, 1 << 26)
            ratio = pick(200, 2)
            with mock.patch.multiple(R, BOMB_FROM=pick(2 << 30, 3000), BOMB_RATIO=ratio, BOMB=R.BOMB.replace("200", str(ratio))):
                for d in (pieces_differ(p, size), text_differs(p, None if b[:2] == b"\x1f\x8b" else pick(None, 500, 1 << 20)), readable_differs(p)):
                    if d:
                        bad.append((i, size, short(s), d))
                seen.add(all_of(lambda: PIECES(p, size))[1:])
        self.none_differ(bad, n)
        self.assertGreater(len(seen), 6, "the ways to fail")

    def test_a_large_log_of_each_kind(self):
        """Pieces as large as they are: the cuts at 1 MB and 4 MB of what is looked at."""
        line = json.dumps({"time": "2026-12-07T10:00:00Z", "user": "dana é", "text": "x" * 300})
        rec = "<Event><System><EventID>1</EventID></System></Event>\n"
        for name, s in (("lines", (line + "\n") * 9000), ("list", "[" + ",\n".join([line] * 9000) + "]"), ("envelope", '{"value": [' + ",".join([line] * 9000) + '], "n": 1}'),
                        ("two lists", '{"a": [' + ",".join([line] * 6000) + '], "b": [' + ",".join([line] * 6000) + "]}"), ("late list", '{"n": "' + "y" * (1 << 21) + '", "a": [{}]}'),
                        ("one record", '[{"n": "' + "y" * (6 << 20) + '"}]'), ("events", "<Events>" + rec * 60000 + "</Events>"),
                        ("csv", "time,user,src_ip\n" + '2026-12-07 10:00:00,"da\nna",10.0.0.1\n' * 90000), ("one line", "x" * (3 << 20))):
            for data in (s.encode(), gzip.compress(s.encode(), 1), s.encode("utf-16")):
                with self.subTest(name):
                    self.assertIsNone(pieces_differ(self.file(data), 1 << 20))

    def test_made_up_files(self):
        for kind, make, name in (("binary file", None, "x.bin"), ("NTFS change journal", usn, "$J"), ("NTFS file table", mft, "$MFT"),
                                 ("Linux logon records", utmp, "wtmp"), ("Linux logon records", utmp, "a/btmp.1"), ("network capture", capture, "a.pcap")):
            bad, n, rows = [], 200 * TIMES, 0
            for i in range(n):
                b = make() if make else b"".join(pick(words(9).encode(), words(9).encode("utf-16-le"), RND.randbytes(9), b"a b\tcd ef" * pick(1, 300), b"abcdef\0") for _ in range(20))
                p = self.file(damaged(b) if RND.random() < .4 else b)
                rows += len(all_of(lambda: rust_rows(kind, p, name))[0])
                d = rows_differ(kind, p, name)
                if d:
                    bad.append((kind, i, d))
            self.assertGreater(rows, n)
            self.none_differ(bad, n)

    def test_the_addresses_of_a_capture(self):
        def one(a):
            return struct.pack("<IIII", 1796637600, 0, 48, 48) + struct.pack("!IHBB", 6 << 28, 8, 17, 64) + a + a[::-1] + struct.pack("!HHHH", 1, 2, 8, 0)
        some = [bytes(pick(0, 0, 0, 1, 255) for _ in range(16)) for _ in range(5000)]
        p = self.file(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101) + b"".join(map(one, some)))
        self.assertIsNone(rows_differ("network capture", p, "x"))
        self.assertIn(str(ipaddress.ip_address(some[0])), {r["id.orig_h"] for _, r in rust_rows("network capture", p, "x")})

    def test_the_lines_of_the_helper(self):
        """The reader can write the helper's lines itself: the same text as _serve writes."""
        for kind, make in (("NTFS file table", mft), ("network capture", capture), ("Linux logon records", utmp)):
            end = "?"
            while end:                                     # without an address that is cut
                p = self.file(b"".join(make() for _ in range(4 if kind != "network capture" else 1)))
                rows, end, _ = all_of(lambda: KINDS[kind](p, "n"))
            self.assertEqual([json.dumps({"rows": rows[i:i + 500]}, default=str) for i in range(0, len(rows), 500)], list(rs._file_rows(kind, p, "n", True)))

    def test_a_zip_member(self):
        """True: the same bytes, and `grow` heard of them. False: Python's zipfile says what is wrong."""
        data = [words(9).encode() * 3000, RND.randbytes(70_000), b"0" * (40 << 20), b"a"]
        path, tmp, seen = self.file(b""), os.path.join(self.tmp, "out"), set()
        for i in range(120):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("a.log", data[i % 4 if i < 8 else pick(0, 1, 3)])          # the large one twice
                z.writestr("b.log", b"next")
            raw = bytearray(b.getvalue())
            if i > 7:
                raw[RND.randrange(40, raw.find(b"PK\1\2"))] ^= pick(1, 128)
            self.file(raw)
            grown = []
            try:
                with zipfile.ZipFile(path) as z:
                    m = z.infolist()[0]
                    with z.open(m) as src:
                        at = src._orig_compress_start
                        try:
                            want = src.read()
                        except Exception:                  # noqa: BLE001 -- damaged
                            want = None
            except zipfile.BadZipFile:
                continue
            ok = rs._unzip(path, at, m.compress_size, m.file_size, m.CRC, tmp, grown.append)
            seen.add(ok)
            self.assertEqual(want is not None, ok)
            self.assertEqual(m.file_size if ok else 0, sum(grown))
            if ok:
                with open(tmp, "rb") as f:
                    self.assertEqual(want, f.read())
        self.assertEqual({True, False}, seen)

        def full(n):
            raise R.Unreadable("the disk is full")
        with self.assertRaisesRegex(R.Unreadable, "is full"):
            rs._unzip(path, at, m.compress_size, m.file_size, m.CRC, tmp, full)

    def test_what_a_model_may_read(self):
        bits = ["password", "PASSWD", "ſecret", "secret", "toKen", "api_key", "apıkey", "access_key", "connection_string", "ConnectionString", "connectİonstring", "=", ":", " ", "\n", "\n", "\r\n",
                "'", '"', "x", "é", "e\u0301", "½", "_", ".", "-", "AKIA" + "A1" * 8, "-----BEGIN RSA PRIVATE KEY", "PuTTY-User-Key-File-3", "export ", "\t", "a=1\n", "b = 2\n", "\u2028", "text of a person\n"]
        names = ["", "a.log", ".env", "x/.env.local", "a.YAML", "deploy.py.txt", "a.key\n", "notes.txt", "c.tf", "a.confı"]
        bad, n = [], 20000 * TIMES
        for i in range(n):
            t, name = "".join(pick(*bits) for _ in range(RND.randint(0, 12))), pick(*names)
            want, got = (R.is_secret(t), R.for_model(name, t)), (rs._is_secret(t), rs._for_model(name, t))
            if want != got:
                bad.append((name, t, want, got))
        self.none_differ(bad, n)
        self.assertIsNone(rs._for_model("a.log", "e\u0301" * (1 << 20)), "Python says it")

    def test_inputs_of_the_other_tests(self):
        bad, n = [], {}

        def note(what, d, path):
            n[what] = n.get(what, 0) + 1
            if d:
                bad.append((what, os.path.basename(str(path)), d))

        def pieces(path, size=None):
            note("pieces", pieces_differ(path, size), path)
            return PIECES(path, size)

        def read_text(path, limit=None):
            note("read_text", text_differs(path, limit), path)
            return READ_TEXT(path, limit)

        def readable(path):
            note("readable", readable_differs(path), path)
            return READABLE(path)

        def for_model(name, text):
            want = FOR_MODEL(name, text)
            note("for_model", None if want == rs._for_model(name or "", text) else "differs", name)
            return want

        def rows(me, what, path, name):
            if what in KINDS:
                note(what, rows_differ(what, path, name), path)
            return HELPER(me, what, path, name)

        def reader(kind):
            def one(path, name):
                note(kind, rows_differ(kind, path, name), path)
                return KINDS[kind](path, name)
            return one
        # The rules are not compared here, and they are most of the time.
        rules = dict(sigma_pass=lambda *a, **k: {"rules": 0, "rows_hit": 0}, correlation_pass=lambda *a, **k: [])
        with mock.patch.multiple(X, pieces=pieces, read_text=read_text, **rules), mock.patch.multiple(R, readable=readable, for_model=for_model, _mft=reader("NTFS file table")), \
                mock.patch.object(R.Helper, "rows", rows):
            for name in SUITES:
                suite = unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name))
                if TIMES == 1:                             # files that a reader needs its whole time or memory for: minutes
                    suite = unittest.TestSuite(s for s in suite if "Hostile" not in str(s))
                unittest.TextTestRunner(stream=open(os.devnull, "w")).run(suite)
        print(n)
        self.assertGreater(sum(n.values()), 50)
        self.none_differ(bad, sum(n.values()))

    def test_real_logs(self):
        spent = {}

        def timed(what, fn):
            t = time.time()
            r = fn()
            spent[what] = spent.get(what, 0) + time.time() - t
            return r
        files = sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*")))
        total = 0
        for f in files:
            total += os.path.getsize(f)
            for size in (None, 1_000_003):
                want = timed(f"pieces {size} Python", lambda: all_of(lambda: PIECES(f, size)))
                got = timed(f"pieces {size} Rust", lambda: all_of(lambda: rs._pieces(f, size or X.PIECE_CHARS, X.read, is_header)))
                self.assertIsNone(first_difference(want, got), os.path.basename(f))
            self.assertIsNone(readable_differs(f), os.path.basename(f))
            text = READ_TEXT(f, 1 << 30)
            want = timed("for_model Python", lambda: FOR_MODEL("a.log", text)), timed("is_secret Python", lambda: R.is_secret(text))
            self.assertEqual(want, (timed("for_model Rust", lambda: rs._for_model("a.log", text)), timed("is_secret Rust", lambda: rs._is_secret(text))))
            want = timed("strings Python", lambda: all_of(lambda: R._strings(f, "x")))
            got = timed("strings Rust", lambda: all_of(lambda: rust_rows("binary file", f, "x")))
            self.assertIsNone(first_difference(want, got), os.path.basename(f))
        if files:
            print(f"{len(files)} files, {total / 1e6:.0f} MB:", {k: round(v, 2) for k, v in spent.items()})


if __name__ == "__main__":
    unittest.main()
