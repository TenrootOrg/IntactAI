"""Two or three analysts on the same case AT THE SAME TIME, in threads -- the
backend is one threaded Flask process, so this is how browsers on different
hosts reach it. Real SQLite store, real case routes (stand-in flask, see
test_case_multi_user.py), stubbed model.

- parallel chat turns on one case: every exchange lands in its asker's thread,
  none lost, none in a colleague's; a turn in a colleague's thread (the owner
  continuing it) and that colleague's own turn both land there;
- two verdicts at once: both recorded, each with its own author;
- two saves of the same form from the same loaded version: exactly one 409.
"""
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_case_multi_user  # noqa: E402,F401  (sets up the store, users and routes)
from test_case_multi_user import Fixture, as_user, case_routes, store, llm_sim, _status, _body  # noqa: E402

_req = threading.local()


class _ThreadReq:
    """case_routes.request, per thread: each analyst sends their own body."""
    method = "POST"
    headers, cookies, view_args, path = {}, {}, {}, "/api/cases/x"

    @property
    def args(self):
        return getattr(_req, "args", {})

    def get_json(self, silent=True):
        return getattr(_req, "body", {})


def _run_all(jobs):
    """Start every job behind one barrier, so they really overlap; re-raise any error."""
    gate, errors, out = threading.Barrier(len(jobs)), [], [None] * len(jobs)

    def _w(i, fn):
        try:
            gate.wait(5)
            out[i] = fn()
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    ts = [threading.Thread(target=_w, args=(i, fn)) for i, fn in enumerate(jobs)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(60)
    if errors:
        raise errors[0]
    return out


class Concurrent(Fixture):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(case_routes, "request", _ThreadReq())
        p.start()
        self.addCleanup(p.stop)

    def _ask(self, uid, q, thread=None):
        def go():
            as_user(uid)
            _req.body = {"question": q, **({"thread": thread} if thread else {})}
            return case_routes.chat(self.case)
        return go

    def test_parallel_chat_turns_land_in_their_own_threads(self):
        def _answer(g, q, history=None, **k):
            time.sleep(0.02)                       # turns overlap inside the model call
            return f"answer to {q}"
        who = {self.olga: "olga", self.otto: "otto", self.adam: "adam"}
        jobs = [self._ask(uid, f"{name} q{i}") for uid, name in who.items() for i in range(3)]
        with mock.patch.object(llm_sim, "chat", side_effect=_answer):
            res = _run_all(jobs)
        self.assertTrue(all(_status(r) == 200 for r in res))
        th = store.get_chat(self.case)
        self.assertEqual(set(th), {"olga", "otto", "adam"})
        for name in who.values():
            msgs = th[name]
            self.assertEqual(len(msgs), 6, name)
            qs = [m["content"] for m in msgs if m["role"] == "user"]
            self.assertEqual(sorted(qs), [f"{name} q{i}" for i in range(3)])
            self.assertTrue(all(m.get("author") == name for m in msgs if m["role"] == "user"))
            for a, b in zip(msgs[::2], msgs[1::2]):   # each answer right after its own question
                self.assertEqual(b["content"], f"answer to {a['content']}")
        self.assertEqual(case_routes._asking_now(self.case), {})

    def test_owner_and_colleague_in_the_same_thread_at_once(self):
        def _answer(g, q, history=None, **k):
            time.sleep(0.02)
            return f"answer to {q}"
        with mock.patch.object(llm_sim, "chat", side_effect=_answer):
            _run_all([self._ask(self.otto, "otto's own"),
                      self._ask(self.olga, "owner continues", thread="otto")])
        th = store.get_chat(self.case)
        self.assertEqual(set(th), {"otto"})
        self.assertEqual(sorted((m["author"], m["content"]) for m in th["otto"] if m["role"] == "user"),
                         [("olga", "owner continues"), ("otto", "otto's own")])

    def test_two_verdicts_at_once_are_both_kept_with_their_authors(self):
        def verdict(uid, fid, status):
            def go():
                as_user(uid)
                return store.validate_timeline_many(self.case, [fid], status)
            return go
        with mock.patch.object(store, "load_graph", side_effect=RuntimeError), \
             mock.patch.object(store, "ack_rows"):
            _run_all([verdict(self.olga, "f1", "false_positive"),
                      verdict(self.otto, "f2", "true_positive"),
                      verdict(self.adam, "f3", "known")])
        vals = {v["finding_id"]: v["by"] for v in store.get_case(self.case)["timeline_validations"]}
        self.assertEqual(vals, {"f1": "olga", "f2": "otto", "f3": "adam"})

    def test_two_saves_from_the_same_version_exactly_one_conflict(self):
        def save(uid, owner):
            def go():
                as_user(uid)
                _req.body = {"case_owner": owner, "version": 0}
                return case_routes.update_case(self.case)
            return go
        for _ in range(5):                         # the race, several times over
            case = store.create_case(f"race {time.time_ns()}", created_by="olga")
            self.case = case
            res = _run_all([save(self.olga, "Olga"), save(self.otto, "Otto"), save(self.adam, "Adam")])
            codes = sorted(_status(r) for r in res)
            self.assertEqual(codes, [200, 409, 409])
            winner = next(r for r in res if _status(r) == 200)
            self.assertEqual(store.get_case(case)["case_owner"], _body(winner)["case_owner"])
            for r in res:
                if _status(r) == 409:
                    self.assertEqual(r[0]["by"], {"Olga": "olga", "Otto": "otto",
                                                  "Adam": "adam"}[_body(winner)["case_owner"]])


if __name__ == "__main__":
    unittest.main()
