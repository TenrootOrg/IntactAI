"""What a crafted file, id or address may not reach: other cases, other files, the backend itself."""
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("INTACT_STORAGE_BASE", tempfile.mkdtemp(prefix="untrusted-"))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: E402
_optional_deps.stub("werkzeug", "werkzeug.security")      # not under test
from services import archive_guard, auth_service, outbound  # noqa: E402
from services.fusion import store  # noqa: E402
from services.storage.workflow_store import get_workflow, save_workflow  # noqa: E402

PURGE = "/api/maintenance/purge"


class AttachTakesRunsOnly(unittest.TestCase):
    def setUp(self):
        self.mine, self.other = store.create_case("Mine"), store.create_case("Other")

    def test_another_case_is_not_a_run(self):
        members, rejected = store.attach_runs(self.mine, [self.other])
        self.assertEqual(([], [self.other]), (members, [r["run_id"] for r in rejected]))
        store.delete_case(self.mine)
        self.assertTrue(store.get_case(self.other))

    def test_a_case_listed_by_an_older_version_survives_the_delete(self):
        store._merge_case_details(self.mine, {"member_run_ids": [self.other]})
        row = get_workflow(self.other)
        row["case_id"] = self.mine
        save_workflow(row)
        store.delete_case(self.mine)
        self.assertTrue(store.get_case(self.other))

    def test_a_free_run_still_attaches_and_is_deleted_with_the_case(self):
        save_workflow({"run_id": "velociraptor_hunt_7", "automation_type": "velociraptor_hunt",
                       "status": "completed", "details": {}})
        self.assertEqual((["velociraptor_hunt_7"], []), store.attach_runs(self.mine, ["velociraptor_hunt_7"]))
        self.assertTrue(store.delete_case(self.mine)["deleted"])
        self.assertIsNone(get_workflow("velociraptor_hunt_7"))


class MemoryCleanUpStaysInItsFolder(unittest.TestCase):
    def test_only_images_are_deleted(self):
        from services.memory import cleanup, raw_store
        d = tempfile.mkdtemp()
        dumps, other = os.path.join(d, "memory_dumps"), os.path.join(d, "intact.db")
        os.makedirs(os.path.join(dumps, "raw_memory"))
        image, link = os.path.join(dumps, "raw_memory", "HOST.raw"), os.path.join(dumps, "link.raw")
        for f in (other, image):
            open(f, "w").close()
        os.symlink(other, link)
        with mock.patch.object(raw_store, "DUMPS_DIR", dumps):
            for p in (other, os.path.join(dumps, "..", "intact.db"), link, image):
                cleanup._remove_host_dump(p, lambda *a: None)
        self.assertTrue(os.path.exists(other))
        self.assertFalse(os.path.exists(image))


class TheBackendDoesNotTrustItsOwnModelCalls(unittest.TestCase):
    def test_the_gate(self):
        for addr in ("127.0.0.1", "::1"):
            self.assertIsNone(auth_service.gate_decision(PURGE, "POST", addr, {}, headers={}))
            self.assertIsNone(auth_service.gate_decision(PURGE, "POST", addr, {}))
            self.assertIsNotNone(auth_service.gate_decision(PURGE, "POST", addr, {}, headers=outbound.HEADERS))

    def test_every_call_to_a_typed_address_is_marked_also_after_a_redirect(self):
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                seen.append((self.path, self.headers.get(outbound.HEADER)))
                if not self.path.startswith("/api/maintenance"):
                    self.send_response(307)
                    self.send_header("Location", PURGE)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
            do_GET = do_POST = _go

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_port}"
        try:
            import openai  # noqa: F401
        except ImportError:
            self.skipTest("openai is not installed")
        from services.agentic.analyzers._llm import call_llm
        from services.llm_catalogs.ollama import list_models
        calls = [lambda: list_models(url), lambda: list_models(url, kind="openai-compatible")]
        for provider in ("ollama", "openai-compatible"):
            cfg = {"agentic": {"llm_mode": "offline", "enabled": True,
                               "offline_llm": {"provider": provider, "model": "m", "url": url}}}
            calls.append(lambda cfg=cfg: call_llm("x", "y", cfg, purpose="probe"))
        for c in calls:
            before = len(seen)
            try:
                c()
            except Exception:  # noqa: BLE001 -- the server gives no real answer
                pass
            if len(seen) == before:
                self.fail("no request arrived")
        self.assertIn(PURGE, [p for p, _ in seen])
        self.assertEqual([], [p for p, mark in seen if not mark])


class CodexReadsNothingButThePrompt(unittest.TestCase):
    def test_its_own_tools_are_off(self):
        from services.agentic import subscription_cli as cli
        from services.fusion.agent_mcp import CLI_FEATURES_OFF
        got = []

        def run(provider, args, home, timeout, stdin_data=None):
            got.append(args)
            with open(args[args.index("-o") + 1], "w") as f:
                f.write("hello")
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.multiple(cli, is_installed=lambda p: True, has_credentials=lambda p: True, _run=run,
                                 _materialize_home=lambda p: tempfile.mkdtemp()):
            cli._run_prompt_codex("codex-subscription", "hi")
        for feat in CLI_FEATURES_OFF:
            self.assertIn(f"features.{feat}=false", got[0])


class SmallMetadataStaysSmall(unittest.TestCase):
    def _zip(self, name, data):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(name, data)
        return zipfile.ZipFile(b)

    def test_a_member_is_never_unpacked_past_the_limit(self):
        z = self._zip("client_info.json", b" " * (17 * 1024 * 1024))
        with self.assertRaises(ValueError):
            archive_guard.read_small(z, "client_info.json")
        from services.offline_collector.importer import _hostname_from_zip
        self.assertIsNone(_hostname_from_zip(z))
        self.assertEqual("HOST-1", _hostname_from_zip(self._zip("client_info.json", b'{"Hostname": "HOST-1"}')))


class TheExportHasNoModelServerKey(unittest.TestCase):
    CFG = {"agentic": {"offline_llm": {"url": "http://m:1", "api_key": "sk-real"}}}

    def test_removed_and_put_back_only_for_the_same_server(self):
        from services.storage import export_import as ei
        out = ei._redact_frontend_config_secrets(self.CFG)
        self.assertNotIn("sk-real", json.dumps(out))
        with mock.patch.object(ei, "load_frontend_config", lambda: self.CFG):
            key = lambda c: ei._protect_frontend_config_credentials(c)["agentic"]["offline_llm"]["api_key"]  # noqa: E731
            self.assertEqual("sk-real", key(out))
            self.assertEqual("", key({"agentic": {"offline_llm": {"url": "http://other", "api_key": "[REDACTED]"}}}))
            self.assertEqual("old", key({"agentic": {"offline_llm": {"url": "http://m:1", "api_key": "old"}}}))


class ThePagesShowIdsAsText(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_the_real_pages(self):
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "untrusted_values.js"), ROOT],
                           capture_output=True, text=True, timeout=90)
        if r.returncode == 77:
            self.skipTest("jsdom is not installed")
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
