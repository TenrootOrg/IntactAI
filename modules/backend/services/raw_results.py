"""A run's raw_results.json, written and read one row at a time.

2026-12-01 stress test: a 69-host upload (Hayabusa 4.9 GB, account usage 1.9 GB in
Velociraptor) was read back into one dict, dumped with json.dump, and loaded again
with json.load at every fuse. The backend reached 5.6 GB and the kernel killed it.

The file stays one valid JSON object {artifact: [row, ...]}, so anything that
json.loads it still works (case bundles, older code). What changes is the layout,
which this module writes and relies on to stream:

    {
    "Artifact.One": [
    {row},
    {row}
    ],
    "Artifact.Two": [
    {row}
    ]
    }

Each row is json.dumps output, which escapes newlines, so it is exactly one line.
A file written the old way (one line) is not streamable: open_payload returns None
and callers keep their json.load path for it.
"""
import json
import os

FILE_NAME = "raw_results.json"


class Writer:
    """Write {artifact: [rows]} one row at a time. Rows of one artifact must arrive
    together (start() a new artifact only when the previous one is done)."""

    def __init__(self, path):
        self.path = path
        self.tmp = path + ".tmp"
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._f = open(self.tmp, "w", encoding="utf-8")
        self._f.write("{\n")
        self._cur = None
        self._first = True
        self._done = set()
        self.counts = {}

    def start(self, artifact):
        if artifact == self._cur:
            return
        if artifact in self._done:
            raise ValueError(f"artifact {artifact!r} already written: rows of one artifact go together")
        self._end()
        self._f.write(("" if not self.counts else ",\n") + json.dumps(artifact) + ": [\n")
        self._cur, self._first = artifact, True
        self.counts.setdefault(artifact, 0)

    def row(self, r):
        self._f.write(("" if self._first else ",\n") + json.dumps(r, default=str))
        self._first = False
        self.counts[self._cur] += 1

    def lines(self, text, n):
        """`n` rows that are text already, one on each line with a comma between them."""
        if n:
            self._f.write(("" if self._first else ",\n") + text)
            self._first = False
            self.counts[self._cur] += n

    def rows(self, artifact, rows):
        n = 0
        for r in rows:
            if not n:
                self.start(artifact)
            self.row(r)
            n += 1
        return n

    def _end(self):
        if self._cur is not None:
            self._f.write("\n]")
            self._done.add(self._cur)
            self._cur = None

    def close(self):
        """Finish the file and put it in place atomically."""
        self._end()
        self._f.write("\n}\n")
        self._f.close()
        os.replace(self.tmp, self.path)
        return self.path

    def abort(self):
        try:
            self._f.close()
        finally:
            try:
                os.remove(self.tmp)
            except OSError:
                pass


class Rows:
    """One artifact's rows, read from disk on each pass. Supports len, iteration,
    indexing (a linear read) and truthiness, which is how callers use the lists."""

    def __init__(self, path, offset, count, skips=None):
        self._path, self._offset, self._count, self._skips = path, offset, count, skips

    def without(self, skips):
        """The same rows, and None for each one that is skipped: it is not parsed. `skips()`
        gives the test of a row's text for one pass."""
        return Rows(self._path, self._offset, self._count, skips)

    def __len__(self):
        return self._count

    def __bool__(self):
        return self._count > 0

    def __iter__(self):
        if not self._count:
            return
        skip = self._skips() if self._skips else None
        with open(self._path, "rb") as f:
            f.seek(self._offset)
            for line in f:
                s = line.strip()
                if not s:
                    continue
                if s[:1] == b"]":
                    return
                if s[-1:] == b",":
                    s = s[:-1]
                yield None if skip and skip(s.decode("utf-8", "replace")) else json.loads(s)

    def at(self, indices):
        """{index: row} for the wanted row numbers, in one pass. Only those rows are
        parsed: the others are counted, not decoded."""
        return dict(self.iter_at(indices))

    def iter_at(self, indices):
        """(index, row) for the wanted row numbers, in file order, one at a time: a caller
        that keeps only what it needs of each row holds one row, not all of them."""
        want = set(indices)
        if not want or not self._count:
            return
        last = max(want)
        i = -1
        with open(self._path, "rb") as f:
            f.seek(self._offset)
            for line in f:
                s = line.strip()
                if not s:
                    continue
                if s[:1] == b"]":
                    return
                i += 1
                if i in want:
                    yield i, json.loads(s[:-1] if s[-1:] == b"," else s)
                if i >= last:
                    return

    def __getitem__(self, i):
        if i < 0:
            i += self._count
        if not 0 <= i < self._count:
            raise IndexError(i)
        return self.at([i])[i]


class Payload:
    """dict-like {artifact: Rows} over a streamed raw_results.json. Opening it reads
    the file once without parsing rows, to note where each artifact starts."""

    def __init__(self, path, index):
        self.path = path
        self._index = index               # artifact -> (offset, count), in file order

    def __contains__(self, k):
        return k in self._index

    def __iter__(self):
        return iter(self._index)

    def __len__(self):
        return len(self._index)

    def __bool__(self):
        return bool(self._index)

    def keys(self):
        return list(self._index)

    def __getitem__(self, k):
        off, n = self._index[k]
        return Rows(self.path, off, n)

    def get(self, k, default=None):
        return self[k] if k in self._index else default

    def items(self):
        return [(k, self[k]) for k in self._index]

    def values(self):
        return [self[k] for k in self._index]

    def counts(self):
        return {k: n for k, (_, n) in self._index.items()}


def open_payload(path):
    """A Payload over `path`, or None when the file is not in the streamed layout
    (an older single-line file, a missing file, anything unexpected)."""
    try:
        f = open(path, "rb")
    except OSError:
        return None
    index, cur, off, n = {}, None, 0, 0
    with f:
        first = f.readline()
        if first.strip() != b"{":
            return None
        pos = f.tell()
        for line in f:
            s = line.strip()
            nxt = pos + len(line)
            if cur is None:
                if s in (b"}", b""):
                    pos = nxt
                    continue
                if not s.endswith(b": ["):
                    return None
                try:
                    cur = json.loads(s[:-3])
                except ValueError:
                    return None
                off, n = nxt, 0
            elif s.startswith(b"]"):
                index[cur] = (off, n)
                cur = None
            elif s:
                n += 1
            pos = nxt
    if cur is not None:                   # cut short: not a finished file
        return None
    return Payload(path, index)


def ensure_streamed(path):
    """Rewrite an older single-line raw_results.json in the streamed layout, in place,
    WITHOUT loading it: rows are decoded one at a time (a few MB of memory for any
    size). True when the file is (now) streamed.

    2026-12-17: a 661 MB single-line payload was refused by the fuse's memory guard
    on a box with 3.7 GB free, and the host's whole Day-2 evidence was missing from
    the case. Streaming it is the cure; the original is replaced only once the new
    file is complete (Writer.close is an atomic rename), and a file that does not
    parse is left exactly as it was."""
    if open_payload(path) is not None:
        return True
    try:
        with open(path, "rb") as f:
            if f.read(1) != b"{":
                return False
    except OSError:
        return False
    dec = json.JSONDecoder()
    w = Writer(path)
    try:
        with open(path, encoding="utf-8") as f:
            st = {"buf": "", "pos": 0, "eof": False}

            def fill():
                chunk = f.read(1 << 22)
                st["eof"] = not chunk
                st["buf"], st["pos"] = st["buf"][st["pos"]:] + chunk, 0

            def ws():
                while True:
                    b, p = st["buf"], st["pos"]
                    while p < len(b) and b[p] in " \t\r\n":
                        p += 1
                    st["pos"] = p
                    if p < len(b) or st["eof"]:
                        return
                    fill()

            def peek():
                ws()
                if st["pos"] >= len(st["buf"]):
                    raise ValueError("unexpected end of file")
                return st["buf"][st["pos"]]

            def take(ch):
                if peek() != ch:
                    raise ValueError(f"expected {ch!r}")
                st["pos"] += 1

            def value():
                while True:
                    ws()
                    try:
                        v, end = dec.raw_decode(st["buf"], st["pos"])
                        if end < len(st["buf"]) or st["eof"]:   # a value cut at the edge reads short
                            st["pos"] = end
                            return v
                    except ValueError:
                        if st["eof"]:
                            raise
                    fill()

            fill()
            take("{")
            while peek() != "}":
                art = value()
                take(":")
                take("[")
                w.start(art)
                while peek() != "]":
                    w.row(value())
                    if peek() == ",":
                        take(",")
                take("]")
                if peek() == ",":
                    take(",")
        w.close()
    except BaseException:
        w.abort()
        return False
    return open_payload(path) is not None


def write(path, data):
    """Write a {artifact: rows} mapping (lists, Rows, any iterables) streamed.
    Writing a Payload over the same file it reads is a no-op."""
    if isinstance(data, Payload) and os.path.abspath(data.path) == os.path.abspath(path):
        return path
    w = Writer(path)
    try:
        for k in (data or {}):
            w.rows(k, data[k] or [])
        return w.close()
    except BaseException:
        w.abort()
        raise
