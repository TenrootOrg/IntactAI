"""The parts of a large log are read side by side, with the same result as one by one."""
import json
import os
import sys
import unittest
from unittest import mock

for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

os.environ["INTACT_FUSION_RUST"] = "0"                     # with the Rust reader there are no workers
import _optional_deps  # noqa: F401,E402
from services.fusion import external_logs as X, part_workers as W  # noqa: E402


def part(no, **more):
    return "\n".join(json.dumps({"time": f"2026-12-06T0{no}:00:{i:02}Z", "host": "WS01", "user": f"u{i}",
                                 "Image": "C:\\Windows\\System32\\whoami.exe", "EventID": 1,
                                 "Channel": "Microsoft-Windows-Sysmon/Operational", **more}) for i in range(30))


PARTS = [part(0), part(1), part(2, src_ip="10.0.0.7"), part(3), part(4)]


def read(workers, parts=PARTS, work=W._Worker.read):
    known, got, here = {}, [], []
    with mock.patch.object(W, "_take", lambda n: workers), mock.patch.object(W, "_taken", 0), \
            mock.patch.object(W._Worker, "read", work):
        for text, done in W.side_by_side(iter(parts), known, lambda *a: None, len(parts), quiet=False, where={}, about="x"):
            here.append(done is None)
            out, s = done or X._read_piece("", "", text, lambda *a: None, use_model=False, known=known, quiet=False, where={}, about="x")
            got.append(json.dumps([out, s], default=str))
    return got, here


class SideBySide(unittest.TestCase):
    def test_same_rows_same_order(self):
        one, _ = read(0)
        two, here = read(2)
        self.assertEqual(one, two)
        self.assertTrue(here[0], "the first part settles the columns")
        self.assertIn(False, here, "the workers read some")

    def test_a_dead_worker_costs_time_not_rows(self):
        got, here = read(2, work=lambda self, job: b"")
        self.assertEqual(read(0)[0], got)
        self.assertTrue(all(here))

    def test_a_log_that_is_cut_off_keeps_the_parts_before_it(self):
        def cut():
            yield from PARTS[:3]
            raise ValueError("not complete")
        got = []
        with mock.patch.object(W, "_take", lambda n: 2), mock.patch.object(W, "_taken", 0), \
                mock.patch.object(W._Worker, "read", lambda self, job: b""), self.assertRaisesRegex(ValueError, "not complete"):
            for text, _ in W.side_by_side(cut(), {}, lambda *a: None, 3):
                got.append(text)
        self.assertEqual(PARTS[:3], got)

    def test_the_workers_are_given_back(self):
        with mock.patch.object(W, "cores", lambda: 8), mock.patch.object(W, "free_memory", lambda: 64 << 30):
            texts = W.side_by_side(iter(PARTS), {}, lambda *a: None, 3)
            next(texts), next(texts)
            self.assertEqual(2, W._taken)
            texts.close()                                  # Stop, in the middle
            self.assertEqual(0, W._taken)


class HowMany(unittest.TestCase):
    """The number comes from the server, whatever its size."""

    def take(self, cores, gb, parts=100):
        with mock.patch.object(W, "cores", lambda: cores), mock.patch.object(W, "free_memory", lambda: int(gb * 2 ** 30)), \
                mock.patch.object(W, "_taken", 0):
            return W._take(parts)

    def test_from_cores_and_memory(self):
        self.assertEqual(0, self.take(1, 64))
        self.assertEqual(0, self.take(2, 64), "one worker is not faster than none")
        self.assertEqual(3, self.take(4, 64))
        self.assertEqual(31, self.take(32, 64))
        self.assertEqual(3, self.take(32, 4), "the memory is the limit")
        self.assertEqual(0, self.take(32, 0), "not known: none")
        self.assertEqual(2, self.take(32, 64, parts=2), "no more than there are parts")

    def test_this_server_can_be_read(self):
        self.assertGreater(W.cores(), 0)
        self.assertGreater(W.free_memory(), 0)


if __name__ == "__main__":
    unittest.main()
