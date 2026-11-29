"""C-069: a kept memory image is shared by every case, so an Operator working in
one case could delete the image another case kept as evidence, and the confirm
did not say whose it was. Now only the case that kept it, or an Admin, may
remove it; the refusal and the listing name the owning case.

G-076: the listing sends the image's name, not its path on the volume, and a
bare name still resolves for "Analyze this image".

The route runs for real with flask and the services it imports stubbed (the
test box has no flask)."""

import ast
import os
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTES = os.path.join(ROOT, "modules/backend/routes/memory_routes.py")
with open(ROUTES, encoding="utf-8") as fh:
    SRC = fh.read()


def _fn(name, ns):
    node = next(n for n in ast.parse(SRC).body if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.get_source_segment(SRC, node), ROUTES, "exec"), ns)
    return ns[name]


class _Req:
    def __init__(self, case=None):
        self.headers = {"X-Case-Id": case} if case else {}
        self.cookies = {}
        self.remote_addr = "10.0.0.5"


class TestRemoveAnotherCasesImage(unittest.TestCase):
    def setUp(self):
        self.removed = []
        self.role_admin = False
        users = types.SimpleNamespace(
            ADMIN="admin",
            caller_has=lambda session, role: self.role_admin,
            caller_name=lambda session: "qa_op",
            request_identity=lambda: None)
        raw_store = types.SimpleNamespace(
            raw_dir=lambda d: os.path.join(d, "raw_memory"),
            remove=lambda name, d, by=None: self.removed.append(name) or {"removed": name, "freed_bytes": 1})
        self._mods = {k: sys.modules.get(k) for k in ("flask", "services", "services.memory")}
        sys.modules["flask"] = types.SimpleNamespace(session={"user": "qa_op"})
        sys.modules["services"] = types.SimpleNamespace(users=users)
        sys.modules["services.memory"] = types.SimpleNamespace(raw_store=raw_store)
        self.ns = {
            "jsonify": lambda d: d, "_is_module_enabled": lambda: True,
            "_DUMPS_DIR": "/data/memory_dumps", "_hidden_cases": lambda: set(),
            "_memory_runs_in_flight": lambda: [], "_run_image": lambda w: None,
            "_dump_origins": lambda: {"/data/memory_dumps/raw_memory/img.raw": {"case_id": "case_A"}},
            "_case_names": lambda: {"case_A": "Acme breach"},
        }
        self.fn = _fn("remove_memory_dump", self.ns)

    def tearDown(self):
        for k, v in self._mods.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    def _call(self, name, case):
        self.ns["request"] = _Req(case)
        self.ns["_active_case_id"] = lambda: case
        return self.fn(name)

    def test_operator_in_another_case_is_refused_and_told_whose_it_is(self):
        body, code = self._call("img.raw", "case_B")
        self.assertEqual(code, 403)
        self.assertIn("Acme breach", body["error"])
        self.assertEqual(self.removed, [])

    def test_operator_in_the_owning_case_may_remove(self):
        res = self._call("img.raw", "case_A")
        self.assertEqual(self.removed, ["img.raw"])
        self.assertEqual(res["removed"], "img.raw")

    def test_admin_may_remove_from_any_case(self):
        self.role_admin = True
        self._call("img.raw", "case_B")
        self.assertEqual(self.removed, ["img.raw"])

    def test_an_image_of_unknown_case_needs_an_admin(self):
        body, code = self._call("other.raw", None)
        self.assertEqual(code, 403)
        self.assertEqual(self.removed, [])


class TestABareNameResolves(unittest.TestCase):
    def test_name_resolves_inside_raw_memory_and_dotdot_does_not_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "raw_memory"))
            img = os.path.join(tmp, "raw_memory", "img.raw")
            with open(img, "wb") as fh:
                fh.write(b"\0" * 2048)
            resolve = _fn("_resolve_dump_path", {"os": os, "_DUMPS_DIR": tmp, "_MIN_DUMP_BYTES": 1024})
            self.assertEqual(resolve("img.raw"), (True, os.path.realpath(img)))
            self.assertFalse(resolve("..")[0])


class TestTheListingSendsNoPath(unittest.TestCase):
    def test_listing_drops_path_and_names_the_case(self):
        self.assertIn('o = dict(origins.get(d.pop("path")) or {})', SRC)
        self.assertIn('o["case_name"] = names.get(o["case_id"])', SRC)


if __name__ == "__main__":
    unittest.main()
