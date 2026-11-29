"""C-101 (decision 9): a case's new Timesketch sketch is shared with the team
group when it is created, unless the case is restricted -- it used to wait for
the next account pass (nightly). C-102: a ready timeline with 0 events is not
reported as "Import completed successfully!"."""

import os
import sys
import tempfile
import types
import unittest
from unittest import mock

os.environ.setdefault("INTACT_STORAGE_BASE", tempfile.mkdtemp(prefix="intact-tsshare-"))
HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.join(os.path.dirname(HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import case_access, timesketch_service as ts  # noqa: E402


class FakeSketch:
    def __init__(self):
        self.acl = []

    def add_to_acl(self, **kw):
        self.acl.append(kw)


class ShareNewSketch(unittest.TestCase):
    def test_an_open_case_sketch_goes_to_the_team(self):
        sk, logs = FakeSketch(), []
        with mock.patch.object(case_access, "restricted_sketches", return_value={}):
            ts._share_with_team(sk, "Acme", lambda m, lvl="info": logs.append(m))
        self.assertEqual(sk.acl, [{"group_list": ["intact-team"], "permissions": ["read", "write"]}])

    def test_a_restricted_case_sketch_is_not_shared(self):
        sk = FakeSketch()
        with mock.patch.object(case_access, "restricted_sketches", return_value={"Acme": ["ann"]}):
            ts._share_with_team(sk, "Acme", lambda m, lvl="info": None)
        self.assertEqual(sk.acl, [])

    def test_a_failed_grant_asks_for_an_account_pass(self):
        sk = FakeSketch()
        sk.add_to_acl = mock.Mock(side_effect=RuntimeError("no such group"))
        from services import tool_accounts
        with mock.patch.object(case_access, "restricted_sketches", return_value={}), \
                mock.patch.object(tool_accounts, "request_reconcile") as rr:
            ts._share_with_team(sk, "Acme", lambda m, lvl="info": None)
        rr.assert_called_once()


class EmptyTimeline(unittest.TestCase):
    def _count(self, meta):
        search_mod = types.ModuleType("timesketch_api_client.search")

        class S:
            def __init__(self, sketch):
                pass

            def from_manual(self, **k):
                pass

            def to_dict(self):
                if isinstance(meta, Exception):
                    raise meta
                return {"meta": meta}
        search_mod.Search = S
        pkg = sys.modules.setdefault("timesketch_api_client", types.ModuleType("timesketch_api_client"))
        with mock.patch.dict(sys.modules, {"timesketch_api_client.search": search_mod}):
            pkg.search = search_mod
            api = types.SimpleNamespace(get_sketch=lambda sid: object())
            return ts._timeline_event_count(api, 3, 7)

    def test_counts(self):
        self.assertEqual(self._count({"es_total_count": 0}), 0)
        self.assertEqual(self._count({"es_total_count": 1234}), 1234)
        self.assertIsNone(self._count({}))
        self.assertIsNone(self._count(RuntimeError("down")))

    def test_zero_events_is_a_warning_not_success(self):
        with open(ts.__file__, encoding="utf-8") as fh:
            src = fh.read()
        block = src[src.index("events = _timeline_event_count(api, sketch_id, timeline_id)"):][:700]
        self.assertIn("if events == 0:", block)
        self.assertIn('"warning")', block.split("else:")[0])


if __name__ == "__main__":
    unittest.main()
