"""The parts of a large log, read side by side.

A log of some GB is read in parts of 64 million characters, and nearly all of the time is
Python on one core. Each worker here is a process of its own that reads one part: how many
there are comes from the server's free cores and memory, and a small server has none (the
parts are then read one after the other, as before).

The result is the same as without them. A part needs one thing of the parts before it: the
columns they settled. A worker starts with what is known at that time. If that has changed
when its turn comes, in a way that changes this part, or if the worker failed, the part is
read again in the backend.
"""
from __future__ import annotations

import collections
import contextlib
import copy
import os
import pickle
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from . import native
from .file_readers import Helper, python_of

# One part: 0.55 GB at its peak (SecurityEvent, 11,400 wide rows), its text and its result
# in the backend, and a margin for rows that are wider.
PART_MEMORY = 1 << 30

_lock = threading.Lock()
_taken = 0                                                  # workers of all files that are read now


def _number(path):
    try:
        with open(path) as f:
            return [int(x) for x in f.read().split() if x.isdigit()]
    except OSError:
        return []


def free_memory() -> int:
    """What this process can still use: the server's free memory, or what is left of the
    container's own limit when that is less. 0 when it is not known."""
    try:
        with open("/proc/meminfo") as f:
            free = next(int(ln.split()[1]) * 1024 for ln in f if ln.startswith("MemAvailable:"))
    except (OSError, StopIteration):
        return 0
    limit, used = _number("/sys/fs/cgroup/memory.max"), _number("/sys/fs/cgroup/memory.current")
    if limit and used:
        with contextlib.suppress(OSError), open("/sys/fs/cgroup/memory.stat") as f:
            # The file cache counts as used, and the kernel frees it when memory is needed.
            used = [used[0] - next((int(ln.split()[1]) for ln in f if ln.startswith("inactive_file ")), 0)]
        free = min(free, limit[0] - used[0])
    return max(0, free)


def cores() -> int:
    n = len(os.sched_getaffinity(0))
    quota = _number("/sys/fs/cgroup/cpu.max")               # "max 100000": no limit, one number
    return min(n, max(1, quota[0] // quota[1])) if len(quota) == 2 else n


def _take(parts) -> int:
    """Workers for one more file: a core and a quarter of the free memory stay for the rest."""
    global _taken
    with _lock:
        n = min(parts, cores() - 1 - _taken, int(free_memory() * 0.75) // PART_MEMORY)
        n = n if n > 1 else 0                              # one worker is not faster than none
        _taken += n
        return n


def _serve():
    """The worker's side: (text, options) in, (rows, summary, columns, log lines) out."""
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)                                          # what a library prints is no result
    with contextlib.suppress(OSError), open("/proc/self/oom_score_adj", "w") as f:
        f.write("900")                                     # when the memory ends, this process goes, not the backend
    from . import external_logs
    while True:
        try:
            text, known, options = pickle.load(sys.stdin.buffer)
        except EOFError:
            return
        lines = []
        try:
            rows, summary = external_logs._read_piece("", "", text, lambda msg, level="info": lines.append((msg, level)),
                                                      use_model=False, known=known, **options)
            got = pickle.dumps((rows, summary, known, lines), 5)
        except Exception:                                  # noqa: BLE001 -- the backend reads it again and says why
            got = b""
        text = rows = None
        out.write(len(got).to_bytes(8, "little") + got)
        out.flush()


class _Worker(Helper):
    def read(self, job) -> bytes:
        """The pickled result, b"" when there is none."""
        if not self.p:
            self.p = subprocess.Popen(python_of("part_workers"), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            pickle.dump(job, self.p.stdin, 5)
            self.p.stdin.flush()
            size = int.from_bytes(self.p.stdout.read(8), "little")
            got = self.p.stdout.read(size)
            return got if len(got) == size else b""
        except (OSError, ValueError, AttributeError):      # it was stopped
            return b""


def _still_right(before, after, known) -> bool:
    """Would the part give the same rows with the columns that are known now?"""
    if before == known:
        return True
    if "part" not in after or before.get("scales") != known.get("scales"):
        return False
    from .external_logs import _same_columns
    have, own, used = after["part"]
    return used == (_same_columns(have, own, known["mapping"]) if known.get("mapping") else own)


def side_by_side(texts, known, log, parts, **options):
    """(text, (rows, summary) or None) for each text, in order; there are about `parts`.
    None: the caller reads it, and `known` then holds the columns that it settled."""
    texts = iter(texts)
    for text in texts:                                     # the first part settles the columns
        yield text, None
        break
    text = next(texts, None)
    if text is None:
        return
    n = 0 if native.on() else _take(parts - 1)             # the Rust reader uses all cores for one part
    if not n:
        yield text, None
        for text in texts:
            yield text, None
        return
    global _taken
    log(f"Intact reads {n} parts at the same time", "info")
    workers = [_Worker() for _ in range(n)]
    free, waiting = collections.deque(workers), collections.deque()
    pool = ThreadPoolExecutor(n, thread_name_prefix="extlog-part")

    def run(job):
        w = free.popleft()
        try:
            return w.read(job)
        finally:
            free.append(w)

    def result():
        text, before, future = waiting.popleft()
        got = future.result()
        if not got:
            return text, None
        rows, summary, after, lines = pickle.loads(got)
        if not _still_right(before, after, known):
            return text, None
        known.clear()
        known.update(after)
        for line in lines:
            log(*line)
        return text, (rows, summary)
    damage = None
    try:
        while text is not None or waiting:
            while text is not None and len(waiting) < n:
                before = copy.deepcopy(known)
                waiting.append((text, before, pool.submit(run, (text, before, options))))
                try:
                    text = next(texts, None)
                except Exception as e:                     # noqa: BLE001 -- the parts before the damage count
                    text, damage = None, e
            yield result()
        if damage:
            raise damage
    finally:
        for w in workers:
            w.close()
        pool.shutdown(wait=False, cancel_futures=True)
        with _lock:
            _taken -= n
