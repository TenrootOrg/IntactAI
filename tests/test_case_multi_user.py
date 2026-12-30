"""Several analysts on one case (stage 2, "Multi-user case work" decisions).

Real SQLite in a temp dir, the real store, users and case routes with a stand-in
`flask` (as test_case_access.py). Covered:
- chat: one thread per user; the chat from before is a read-only "Earlier chat"
  and is never lost; the model's history is the asked thread only; the pending
  "confirm" offer belongs to the user it was made to; who may ask / clear where;
  "X is asking…" while a turn runs, and its expiry; the GET payload and its
  unchanged-since answer.
- presence: who else has the case open, dropped after PRESENCE_TTL_S.
- versions: a form saved over a newer version is refused (409 {by, at}), a failed
  save gives its claim back, any successful change moves the case version.
- attribution {by, at} on verdicts, identity verdicts, manual events, evidence,
  steering, kept reports and log lines.
- restricted cases: the new endpoint is behind the same case gate.
"""
import os
import shutil
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
_BASE = tempfile.mkdtemp(prefix="intact-multi-user-")
os.environ["INTACT_STORAGE_BASE"] = _BASE
import atexit  # noqa: E402
atexit.register(shutil.rmtree, _BASE, True)

try:
    import flask  # noqa: F401
except ImportError:
    _flask = types.ModuleType("flask")

    class _Blueprint:
        def __init__(self, *a, **k):
            pass

        def __getattr__(self, _name):
            return lambda *a, **k: a[0] if a and isinstance(a[0], types.FunctionType) else (lambda f: f)
    _flask.Blueprint = _Blueprint
    _flask.jsonify = lambda *a, **k: a[0] if a else k
    _flask.g = types.SimpleNamespace(case_id=None)
    _flask.request = types.SimpleNamespace(args={}, headers={}, cookies={}, view_args={}, endpoint=None)
    _flask.has_request_context = lambda: False
    _flask.session = {}
    _flask.Response = object
    _flask.send_file = lambda *a, **k: types.SimpleNamespace(headers={}, args=a, kw=k)
    sys.modules["flask"] = _flask

import _optional_deps  # noqa: F401,E402
from services.storage import init_storage  # noqa: E402

init_storage()
from services import case_access, users  # noqa: E402
from services.fusion import actions, store, llm_sim  # noqa: E402
import importlib.util  # noqa: E402


def _load_route(name):
    spec = importlib.util.spec_from_file_location(
        f"{name}_under_test", os.path.join(ROOT, f"modules/backend/routes/{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


case_routes = _load_route("case_routes")

# Who is calling, per thread: several analysts at once in the concurrency test.
_who = threading.local()


class _Session:
    """The Flask session of whichever analyst this thread is."""
    def get(self, k, default=None):
        return (getattr(_who, "s", None) or {}).get(k, default)

    def __bool__(self):
        return bool(getattr(_who, "s", None))


def as_user(uid):
    _who.s = {"uid": uid, "user": (users.get(uid) or {}).get("username")} if uid else None


def _actor():
    return ((getattr(_who, "s", None) or {}).get("user")) or "system"


class _Req:
    def __init__(self, body=None, args=None, method="POST"):
        self._b, self.args, self.method = body or {}, args or {}, method
        self.headers, self.cookies, self.view_args, self.path = {}, {}, {}, "/api/cases/x/chat"

    def get_json(self, silent=True):
        return self._b


def _status(res):
    return res[1] if isinstance(res, tuple) else 200


def _body(res):
    return res[0] if isinstance(res, tuple) else res


def _quiet_chat_patches(answer=lambda *a, **k: "the answer"):
    """Everything chat_case calls besides the store, stubbed (as test_fusion2_case_state)."""
    from services.fusion import injection, decision_model as dm
    return [mock.patch.object(store, "view_graph"),
            mock.patch.object(injection, "take_hits", return_value=[]),
            mock.patch.object(injection, "note", return_value=""),
            mock.patch.object(llm_sim, "detect_disposition", return_value=None),
            mock.patch.object(dm, "chat_verdict", return_value=None),
            mock.patch.object(dm, "entity_estimates", return_value=""),
            mock.patch.object(store, "_configured_fusion_model", return_value=(None, None, None)),
            mock.patch.object(store, "_case_mask", return_value=None),
            mock.patch.object(store, "_effective_output_cap", return_value=None),
            mock.patch.object(store, "_llm_identity_budget", return_value=None),
            mock.patch.object(store, "_reported", return_value=None),
            mock.patch.object(llm_sim, "chat", side_effect=answer)]


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        users.ensure_table()
        c = users.get_connection()
        c.execute("DELETE FROM users")
        c.execute("DELETE FROM workflows")
        c.commit()
        users.invalidate()
        case_access.invalidate()
        cls.adam = users.create("adam", "h", users.ADMIN, "t", False)
        cls.olga = users.create("olga", "h", users.OPERATOR, "t", False)
        cls.otto = users.create("otto", "h", users.OPERATOR, "t", False)
        cls.rita = users.create("rita", "h", users.READONLY, "t", False)
        store.ensure_system_case()

    def setUp(self):
        self.case = store.create_case(f"Case {self.id()[-40:]}", created_by="olga")
        self.patches = [mock.patch.object(case_routes, "session", _Session()),
                        mock.patch.object(store, "_actor", _actor),
                        mock.patch.object(store, "fuse_case"),
                        mock.patch.object(case_routes, "flask_g", types.SimpleNamespace())]
        for p in self.patches + _quiet_chat_patches():
            p.start()
            self.addCleanup(p.stop)
        case_routes._PRESENCE.clear()
        case_routes._ASKING.clear()
        as_user(None)

    def req(self, body=None, args=None, method="POST"):
        return mock.patch.object(case_routes, "request", _Req(body, args, method))

    def ask(self, uid, q, thread=None):
        as_user(uid)
        with self.req({"question": q, **({"thread": thread} if thread else {})}):
            return case_routes.chat(self.case)

    def get_chat(self, uid, args=None):
        as_user(uid)
        with self.req(args=args, method="GET"):
            return case_routes.chat_history(self.case)


class ChatThreads(Fixture):
    def test_rate_limit_survives_reopening_shared_chat_without_polluting_retry(self):
        with mock.patch.object(llm_sim, "chat", side_effect=llm_sim.LLMUnavailable("rate_limited")):
            self.ask(self.olga, "opening question")
        for uid in (self.olga, self.otto):
            messages = self.get_chat(uid)["messages"]
            self.assertEqual([m["content"] for m in messages],
                             ["opening question", llm_sim.llm_error_message("rate_limited")])
        with mock.patch.object(llm_sim, "chat", return_value="answered") as retry:
            self.ask(self.olga, "opening question")
            self.assertEqual(retry.call_args.kwargs["history"], [])
        self.assertEqual(len(self.get_chat(self.olga)["messages"]), 4)

    def test_each_user_asks_in_their_own_thread_with_author_and_time(self):
        self.assertEqual(_status(self.ask(self.olga, "who is srv?")), 200)
        self.assertEqual(_status(self.ask(self.otto, "and dc01?")), 200)
        th = store.get_chat(self.case)
        self.assertEqual([m["content"] for m in th["olga"]], ["who is srv?", "the answer"])
        self.assertEqual([m["content"] for m in th["otto"]], ["and dc01?", "the answer"])
        q = th["olga"][0]
        self.assertEqual((q["role"], q["author"]), ("user", "olga"))
        self.assertRegex(q["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")
        self.assertNotIn("author", th["olga"][1], "the answer is the model's")
        self.assertEqual(store.get_case(self.case).get("chat_messages"), [], "the old list is not written")

    def test_one_sentence_makes_one_card(self):
        """The model's own card and the keyword offer were two cards, for two findings."""
        offer = {"target": "f1", "label": "Eventlog Cleared", "verdict": "malicious", "attribution": "other", "scope": "case"}
        for made, said in (([{"id": "a1"}], False), ([], True)):
            with mock.patch.object(llm_sim, "detect_disposition", return_value=offer), \
                 mock.patch.object(actions, "turn_proposals", return_value=made), \
                 mock.patch.object(actions, "propose", return_value={"id": "a2"}) as card:
                self.assertEqual("Did you mean to mark" in _body(self.ask(self.olga, "it is the real attack")).get("answer", ""), said)
                self.assertEqual(card.called, said)

    def test_the_model_sees_shared_context(self):
        self.ask(self.olga, "first olga question")
        self.ask(self.otto, "otto's question")
        seen = []
        with mock.patch.object(llm_sim, "chat", side_effect=lambda g, q, history=None, **k:
                               seen.append([m["content"] for m in history]) or "ok"):
            self.ask(self.olga, "second olga question")
        self.assertEqual(seen, [["first olga question", "the answer", "otto's question", "the answer"]])

    def test_the_earlier_chat_is_read_only_and_kept(self):
        store._merge_case_details(self.case, {"chat_messages": [{"role": "user", "content": "old q"},
                                                                {"role": "assistant", "content": "old a"}]})
        out = _body(self.get_chat(self.otto))
        self.assertEqual(len(out["threads"]), 1)
        self.assertEqual([m["content"] for m in out["messages"]], ["old q", "old a"])
        self.assertEqual(_status(self.ask(self.otto, "x", thread=store.EARLIER_CHAT)), 400)
        self.assertRaises(ValueError, store.chat_case, self.case, "x", user="otto", thread=store.EARLIER_CHAT)
        self.ask(self.otto, "new")
        self.assertEqual(len(store.get_case(self.case)["chat_messages"]), 2, "never lost, never added to")
        # only the owner / an Admin may clear it
        as_user(self.otto)
        with self.req({"thread": store.EARLIER_CHAT}, method="DELETE"):
            self.assertEqual(_status(case_routes.chat_clear(self.case)), 403)
        as_user(self.olga)
        with self.req({"thread": store.EARLIER_CHAT}, method="DELETE"):
            self.assertEqual(_status(case_routes.chat_clear(self.case)), 200)
        self.assertEqual(store.get_case(self.case)["chat_messages"], [])
        self.assertEqual(len(store.get_chat(self.case)["otto"]), 2, "otto's own thread untouched")

    def test_one_case_conversation_and_permissions(self):
        store._merge_case_details(self.case, {"chat_messages": [{"role": "user", "content": "old"}]})
        self.ask(self.otto, "o")
        self.ask(self.adam, "a")
        store.append_chat_exchange(self.case, "Autopilot run", "technical data", user="autopilot", thread="otto")
        store.append_chat_exchange(self.case, "internal", "noise", user="system")
        for user, allowed in [(self.olga, True), (self.otto, True), (self.rita, False)]:
            out = _body(self.get_chat(user))
            t, = out["threads"]
            self.assertEqual(t["messages"], out["messages"])
            self.assertEqual(t["can_write"], allowed)
            self.assertFalse(t["can_clear"])
            self.assertEqual([m["content"] for m in t["messages"]], ["old", "o", "the answer", "a", "the answer"])
            self.assertEqual([m.get("author") for m in t["messages"] if m.get("author")], ["otto", "adam"])

    def test_who_may_continue_a_colleagues_thread(self):
        self.ask(self.otto, "otto asks")
        self.assertEqual(_status(self.ask(self.rita, "x")), 403, "Read-only cannot ask at all")
        self.assertEqual(_status(self.ask(self.adam, "admin continues", thread="otto")), 200)
        self.assertEqual(_status(self.ask(self.olga, "owner continues", thread="otto")), 200)
        th = store.get_chat(self.case)["otto"]
        self.assertEqual([(m.get("author"), m["content"]) for m in th if m["role"] == "user"],
                         [("otto", "otto asks"), ("adam", "admin continues"), ("olga", "owner continues")])
        self.assertNotIn("adam", store.get_chat(self.case), "stored in otto's thread, not a new one")
        otto2 = users.create("otto2", "h", users.OPERATOR, "t", False)
        self.assertEqual(_status(self.ask(otto2, "x", thread="otto")), 403)

    def test_clear_is_own_thread_only(self):
        self.ask(self.otto, "o")
        self.ask(self.adam, "a")
        as_user(self.otto)
        with self.req({"thread": "adam"}, method="DELETE"):
            self.assertEqual(_status(case_routes.chat_clear(self.case)), 403)
        with self.req({}, method="DELETE"):
            self.assertEqual(_status(case_routes.chat_clear(self.case)), 200)
        self.assertEqual(set(store.get_chat(self.case)), {"adam"})

    def test_each_thread_keeps_the_cap(self):
        with mock.patch.object(store, "_CHAT_HISTORY_CAP", 4):
            for i in range(5):
                store.append_chat_exchange(self.case, f"q{i}", f"a{i}", user="otto")
            store.append_chat_exchange(self.case, "olga q", "a", user="olga")
        th = store.get_chat(self.case)
        self.assertEqual([m["content"] for m in th["otto"]], ["q3", "a3", "q4", "a4"])
        self.assertEqual(len(th["olga"]), 2)

    def test_unchanged_since_version_answers_small(self):
        self.ask(self.otto, "o")
        v = _body(self.get_chat(self.olga))["version"]
        out = _body(self.get_chat(self.olga, {"since": v}))
        self.assertTrue(out.get("unchanged"))
        self.assertNotIn("threads", out)
        self.ask(self.otto, "again")
        out = _body(self.get_chat(self.olga, {"since": v}))
        self.assertIn("threads", out)
        self.assertNotEqual(out["version"], v)


class FirstSaveOfASection(Fixture):
    def test_a_stale_version_on_a_never_saved_section_is_a_conflict_not_a_crash(self):
        """Re-test NEW-R3-006: the section had no {by, at} yet, so the clash was
        empty and nothing was raised -- the route then read a missing 'v' (500)."""
        cid = self.case["case_id"] if isinstance(self.case, dict) else self.case
        with self.assertRaises(store.EditConflict):
            store.claim_edit(cid, "details", 1, by="olga")
        stamp = store.claim_edit(cid, "details", 0, by="olga")      # the right base still saves
        self.assertEqual(stamp["v"], 1)


class PendingConfirmIsPerUser(Fixture):
    def test_a_colleagues_confirm_does_not_apply_my_offer(self):
        offer = {"target": "f1", "label": "PsExec", "verdict": "benign", "attribution": "it_admin",
                 "scope": "case"}
        with mock.patch.object(llm_sim, "detect_disposition", return_value=offer):
            self.ask(self.olga, "the psexec was IT")
        self.assertEqual(set(store.get_case(self.case)["pending_dispositions"]), {"olga"})
        with mock.patch.object(store, "set_disposition") as sd:
            self.ask(self.otto, "confirm")
            sd.assert_not_called()
            self.assertIn("olga", store.get_case(self.case)["pending_dispositions"])
            self.ask(self.olga, "confirm")
            sd.assert_called_once()
        self.assertEqual(store.get_case(self.case)["pending_dispositions"], {})

    def test_the_pre_multi_user_offer_belongs_to_nobody(self):
        store._merge_case_details(self.case, {"pending_disposition": {"target": "f1", "label": "x",
                                                                      "verdict": "benign",
                                                                      "attribution": "it_admin"}})
        with mock.patch.object(store, "set_disposition") as sd:
            self.ask(self.olga, "confirm")
        sd.assert_not_called()


class AskingAndPresence(Fixture):
    def test_a_running_turn_shows_who_is_asking_and_clears_after(self):
        during = {}

        def _slow(*a, **k):
            during["payload"] = _body(case_routes._chat_payload(self.case, store.get_case(self.case)))
            return "done"
        with mock.patch.object(llm_sim, "chat", side_effect=_slow):
            self.ask(self.otto, "slow one")
        t = next(t for t in during["payload"]["threads"] if t["user"] == "otto")
        self.assertEqual((t["asking"], t["asking_by"]), (True, ["otto"]))
        after = _body(self.get_chat(self.olga))
        self.assertFalse(any(t["asking"] for t in after["threads"]))

    def test_a_failed_turn_clears_its_asking_mark(self):
        with mock.patch.object(llm_sim, "chat", side_effect=RuntimeError("model down")):
            with self.assertRaises(RuntimeError):
                self.ask(self.otto, "x")
        self.assertEqual(case_routes._asking_now(self.case), {})

    def test_a_stuck_turn_expires(self):
        case_routes._ASKING[self.case] = {("otto", "otto"): 1000.0}
        with mock.patch.object(case_routes._time, "monotonic", return_value=1000.0 + 5):
            self.assertEqual(case_routes._asking_now(self.case), {"otto": ["otto"]})
        with mock.patch.object(case_routes._time, "monotonic",
                               return_value=1000.0 + case_routes.ASKING_TTL_S + 1):
            self.assertEqual(case_routes._asking_now(self.case), {})

    def test_presence_lists_others_and_drops_the_silent(self):
        with mock.patch.object(case_routes._time, "monotonic", return_value=100.0):
            self.assertEqual(case_routes._seen(self.case, "olga"), [])
            self.assertEqual(case_routes._seen(self.case, "otto"), ["olga"])
            case_routes._seen(self.case, "system")                 # the box itself is nobody
        with mock.patch.object(case_routes._time, "monotonic", return_value=100.0 + 30):
            self.assertEqual(case_routes._seen(self.case, "olga"), ["otto"])
        with mock.patch.object(case_routes._time, "monotonic",
                               return_value=100.0 + 30 + case_routes.PRESENCE_TTL_S + 1):
            self.assertEqual(case_routes._seen(self.case, "adam"), [], "both silent past the TTL")

    def test_the_version_endpoint_is_presence_too(self):
        as_user(self.otto)
        case_routes.case_version(self.case)
        as_user(self.olga)
        out = _body(case_routes.case_version(self.case))
        self.assertEqual((out["me"], out["here"]), ("olga", ["otto"]))


class Versions(Fixture):
    def patch_case(self, uid, body):
        as_user(uid)
        with self.req(body, method="PATCH"):
            return case_routes.update_case(self.case)

    def test_a_save_over_a_newer_version_is_refused_with_who_and_when(self):
        v0 = (store.get_case(self.case).get("edit_versions") or {}).get("details", {}).get("v", 0)
        r1 = self.patch_case(self.olga, {"case_owner": "Olga", "version": v0})
        self.assertEqual(_status(r1), 200)
        r2 = self.patch_case(self.otto, {"case_owner": "Otto", "version": v0})
        self.assertEqual(_status(r2), 409)
        self.assertEqual((_body(r2)["error"], _body(r2)["by"]), ("conflict", "olga"))
        self.assertTrue(_body(r2)["at"])
        self.assertEqual(store.get_case(self.case)["case_owner"], "Olga", "nothing overwritten")
        r3 = self.patch_case(self.otto, {"case_owner": "Otto", "version": _body(r1)["version"]})
        self.assertEqual(_status(r3), 200, "after a reload the save goes through")

    def test_a_client_without_a_version_is_not_checked(self):
        self.assertEqual(_status(self.patch_case(self.olga, {"case_owner": "A"})), 200)
        self.assertEqual(_status(self.patch_case(self.otto, {"case_owner": "B"})), 200)

    def test_a_refused_save_gives_its_claim_back(self):
        r = self.patch_case(self.olga, {"case_status": "finished", "version": 0})
        self.assertEqual(_status(r), 400)
        self.assertEqual(_status(self.patch_case(self.otto, {"case_owner": "Otto", "version": 0})), 200,
                         "a failed save is not a change a colleague must reload for")

    def test_sections_are_independent(self):
        self.patch_case(self.olga, {"case_owner": "Olga", "version": 0})
        as_user(self.otto)
        with self.req({"min_severity": "high", "version": 0}):
            self.assertEqual(_status(case_routes.save_config(self.case)), 200)

    def test_claims_move_the_case_version_with_who(self):
        self.patch_case(self.olga, {"case_owner": "Olga"})
        cv = store.get_case(self.case)["case_version"]
        self.assertEqual((cv["v"], cv["by"]), (1, "olga"))
        store.bump_case_version(self.case, "otto")
        self.assertEqual(store.get_case(self.case)["case_version"]["v"], 2)

    def test_any_successful_change_moves_the_case_version_once(self):
        resp = types.SimpleNamespace(status_code=200)
        as_user(self.otto)
        with mock.patch.object(case_routes, "request", _Req(method="POST")):
            case_routes._bump_after(self.case, "timeline/validate", resp)
            case_routes._bump_after(self.case, "chat", resp)                 # has its own poll
            case_routes._bump_after(self.case, "fuse", types.SimpleNamespace(status_code=500))
        cv = store.get_case(self.case)["case_version"]
        self.assertEqual((cv["v"], cv["by"]), (1, "otto"))
        with mock.patch.object(case_routes, "request", _Req(method="GET")):
            case_routes._bump_after(self.case, "timeline", resp)
        self.assertEqual(store.get_case(self.case)["case_version"]["v"], 1, "a read is no change")


class Attribution(Fixture):
    def test_timeline_verdict_records_by_and_at_and_the_row_shows_them(self):
        as_user(self.otto)
        with mock.patch.object(store, "load_graph", side_effect=RuntimeError), \
             mock.patch.object(store, "ack_rows"):
            store.validate_timeline_many(self.case, ["f1"], "false_positive")
        d = store.get_case(self.case)
        v = d["timeline_validations"][0]
        self.assertEqual(v["by"], "otto")
        self.assertTrue(v["at"])
        self.assertEqual(d["dispositions"][0]["by"], "otto", "not the old 'operator' placeholder")
        self.assertEqual(store._verdict_who({"by": "otto", "at": "t"}, "false_positive"),
                         {"verdict_by": "otto", "verdict_at": "t"})
        self.assertEqual(store._verdict_who({"by": "operator"}, "known"), {}, "old records show nothing")
        self.assertEqual(store._verdict_who({"by": "otto"}, "pending"), {})

    def test_a_disposition_records_when(self):
        as_user(self.adam)
        store.set_disposition(self.case, "f2", by="adam")
        disp = store.get_case(self.case)["dispositions"][0]
        self.assertEqual(disp["by"], "adam")
        self.assertTrue(disp["at"])

    def test_identity_verdict_and_manual_event_and_evidence(self):
        as_user(self.olga)
        store.set_identity_verdict(self.case, ["acct:1"], "compromised", name="bob")
        self.assertEqual(store.get_case(self.case)["identity_verdicts"][0]["by"], "olga")
        ev = store.add_manual_timeline_event(self.case, {"title": "GPO push", "ts": "2026-01-01T00:00:00"})
        self.assertEqual(ev["by"], "olga")
        as_user(self.otto)
        store.validate_timeline(self.case, ev["finding_id"], "known")
        row = store.get_case(self.case)["manual_timeline_events"][0]
        self.assertEqual(row["by"], "otto", "who set the row's verdict last")
        import io
        from services.fusion import case_files
        mock.patch.object(case_files, "DATA_DIR", os.path.join(_BASE, "case_files")).start()
        self.addCleanup(mock.patch.stopall)
        item = case_files.add(self.case, io.BytesIO(b"hello"), "a.txt", name="note", description="d")
        self.assertEqual(item["added_by"], "otto")
        as_user(self.adam)
        item = case_files.update(self.case, item["id"], {"description": "better"})
        self.assertEqual((item["edited_by"], bool(item["edited_at"])), ("adam", True))

    def test_steering_records_who_changed_it_only_on_a_change(self):
        as_user(self.otto)
        store.set_master_prompt(self.case, "focus on the DC")
        d = store.get_case(self.case)
        self.assertEqual(d["master_prompt_by"], "otto")
        as_user(self.adam)
        store.set_analysis_config(self.case, {"master_prompt": "focus on the DC"})
        self.assertEqual(store.get_case(self.case)["master_prompt_by"], "otto", "same text: no new author")

    def test_log_lines_name_the_user_and_a_kept_report_its_author(self):
        as_user(self.otto)
        store.log_case_event(self.case, "Evidence deleted", "info", "x")
        self.assertEqual(store.get_case(self.case)["activity_log"][-1]["by"], "otto")
        as_user(None)
        store.log_case_event(self.case, "Auto-fuse", "info", "x")
        self.assertNotIn("by", store.get_case(self.case)["activity_log"][-1])
        store._GEN_BY[self.case] = "adam"
        try:
            self.assertEqual(store.report_author(self.case), "adam", "the Regenerate click, not the worker")
        finally:
            store._GEN_BY.pop(self.case, None)


class RestrictedCasesStayHidden(Fixture):
    def test_the_new_endpoint_goes_through_the_case_gate(self):
        secret = store.create_case("Secret multi", created_by="olga")
        with mock.patch("services.tool_accounts.request_reconcile"):
            case_access.set_access(secret, True, [], users.get(self.olga))
        try:
            req = types.SimpleNamespace(endpoint="case.case_version", view_args={"case_id": secret},
                                        headers={}, cookies={})
            sess = {"uid": self.otto, "user": "otto"}
            self.assertEqual(case_access.check_request(req, sess), "case not found")
            self.assertIsNone(case_access.check_request(req, {"uid": self.olga, "user": "olga"}))
        finally:
            with mock.patch("services.tool_accounts.request_reconcile"):
                case_access.set_access(secret, False, [], None)

    def test_every_new_route_has_a_policy_rule(self):
        from services import access_policy
        for ep in ("case.case_version", "case.chat", "case.chat_history", "case.chat_clear"):
            self.assertIn(ep, access_policy.POLICY)


if __name__ == "__main__":
    unittest.main()
