"""The Log while data is loaded for the first time: how far the reading, the fusion and the report are (2026-12-31)."""
import gzip
import io
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "modules", "backend"), HERE]
import _optional_deps  # noqa: E402,F401
from services.fusion import external_logs, llm_sim, questionnaire, store  # noqa: E402


class Reading(unittest.TestCase):
    def test_the_measure_is_the_text_not_the_packed_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.zip")
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("same.log", b"GET / 200\n" * 90_000)          # packs to almost nothing
                z.writestr("random.log", os.urandom(50_000))
                z.writestr("rotated.log.gz", gzip.compress(b"x" * 300_000))
                z.writestr("damaged.gz", b"no")
                z.writestr("inner.7z", b"y" * 100)
            self.assertEqual({n: s for n, s in external_logs._expected(path).items() if n != "damaged.gz"},
                             {"same.log": 900_000, "random.log": 50_000, "rotated.log.gz": 300_000, "inner.7z": 1000})
        self.assertEqual(external_logs._expected(io.BytesIO(b"not a zip")), {})


class Work(unittest.TestCase):
    def lines(self, *actions):
        got = {}
        ws = mock.Mock(mutate_run_details=lambda cid, fn: fn(got))
        with mock.patch.object(store, "get_case", lambda c: {"name": "x"}), mock.patch.object(store, "_ws", lambda: ws):
            for a in actions:
                store.log_case_event("case_1", a, "info", "text")
        return [e["detail"] for e in got["activity_log"]]

    def test_each_line_of_the_ai_says_which_work_it_is_and_how_far(self):
        self.assertEqual(self.lines("LLM · calling the model"), ["text"])
        with llm_sim.job("report"):
            llm_sim.job_at(40)
            llm_sim.job_at(30)                                            # a second round adds work: it does not go back
            self.assertEqual(self.lines("LLM · calling the model", "Report · still waiting on the model", "Timeline · saved"),
                             ["text · report: 40% completed"] * 2 + ["text"])
            with llm_sim.job("questionnaire"):
                self.assertEqual(self.lines("LLM · calling the model"), ["text · questionnaire: 0% completed"])
            self.assertEqual(self.lines("Report saved"), ["text · report: 40% completed"])
        self.assertEqual(self.lines("LLM · calling the model"), ["text"])

    def test_the_calls_in_other_threads_belong_to_it_too(self):
        with llm_sim.job("report"):
            self.assertEqual(llm_sim._with_deadline(llm_sim.job_text, 5, "t"), " · report: 0% completed")
            self.assertEqual(questionnaire._start("search", llm_sim.job_text).result(5), " · search: 0% completed")

    def test_a_long_call_says_something_every_30_seconds(self):
        said, now = [], [0.0]
        with mock.patch.object(llm_sim.time, "monotonic", lambda: now[0]), mock.patch.object(llm_sim, "_case_event", lambda *a: said.append(now[0])), \
                llm_sim.job("report"):
            for now[0] in range(0, 100, 10):
                llm_sim.job_beat("case_1", "Report", "x")
        self.assertEqual(said, [30, 60, 90])


if __name__ == "__main__":
    unittest.main()
