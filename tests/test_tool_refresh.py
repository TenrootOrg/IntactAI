"""Settings -> Velociraptor -> Third-party tools: updating a tool must never cost
the copy that works. A web page answered in its place, a dead address or a new file
name are all served here by a local HTTP server."""
import http.server
import io
import os
import sys
import tempfile
import threading
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "modules/backend"), os.path.dirname(os.path.abspath(__file__))]
import _optional_deps  # noqa: E402,F401
from services import tools_download_service as T  # noqa: E402


def zipped(text):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("tool.txt", text)
    return b.getvalue()


NEW = zipped("new")
PAGES = {"/lolrmm.csv": b"name,v2\n", "/tool.zip": NEW, "/same.csv": b"same\n", "/t-2.0.zip": NEW,
         "/dead-share.zip": b"<!DOCTYPE html><html>gone</html>", "/unused.zip": NEW}


class Handler(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        self.hits.append(self.path)
        body = PAGES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *a):
        pass


class Refresh(unittest.TestCase):
    def setUp(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.url = "http://127.0.0.1:%d/" % srv.server_port
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name
        Handler.hits.clear()

    def put(self, name, data):
        with open(os.path.join(self.dir, name), "wb") as f:
            f.write(data)

    def read(self, name):
        with open(os.path.join(self.dir, name), "rb") as f:
            return f.read()

    def run_(self, *tools, inventory=(), **kw):
        cfg = {"audit_tools": [dict({"type": "direct_url", "enabled": False, "url": self.url + t["file"]}, **t)
                               for t in tools], "velociraptor_inventory": list(inventory)}
        for t in cfg["audit_tools"]:
            t.pop("file")
        return T.download_tools_from_config(self.dir, cfg, lambda *a: None, **kw)

    def test_update_replaces_and_reports_only_what_changed(self):
        self.put("tool.zip", zipped("old"))
        self.put("same.csv", b"same\n")
        r = self.run_({"name": "Tool", "file": "tool.zip"}, {"name": "Same", "file": "same.csv"},
                      {"name": "NotHere", "file": "unused.zip"}, refresh=True)
        self.assertEqual(NEW, self.read("tool.zip"))
        self.assertEqual({"tool.zip": "tool.zip"}, r["changed"])
        self.assertEqual((["Tool"], ["Same"]), (r["downloaded"], r["already_exists"]))
        self.assertNotIn("/unused.zip", Handler.hits)      # update does not add optional tools

    def test_a_web_page_or_a_dead_address_keeps_the_working_copy(self):
        old = zipped("old")
        self.put("dead-share.zip", old)
        self.put("gone.zip", old)
        with mock.patch.object(T.time, "sleep") as slept:
            r = self.run_({"name": "Page", "file": "dead-share.zip"}, {"name": "Gone", "file": "gone.zip"}, refresh=True)
        self.assertEqual((old, old), (self.read("dead-share.zip"), self.read("gone.zip")))
        self.assertEqual((["Page", "Gone"], {}), (r["failed"], r["changed"]))
        self.assertEqual([self.url + "dead-share.zip", self.url + "gone.zip"], r["dead"])
        slept.assert_not_called()                          # no minute of retries for a dead address
        self.assertEqual([], [f for f in os.listdir(self.dir) if f.endswith(".part")])

    def test_a_new_release_with_a_new_name_names_the_old_file(self):
        self.put("t-1.0.zip", zipped("old"))
        r = self.run_({"name": "T", "file": "t-2.0.zip", "cache_pattern": r"^t-.*\.zip$"}, refresh=True)
        self.assertEqual({"t-2.0.zip": "t-1.0.zip"}, r["changed"])

    def test_a_file_the_operator_registered_is_left_alone(self):
        self.put("tool.zip", b"PK mine")
        self.put("velo_tools.map", b"MyTool\ttool.zip\n")
        self.run_({"name": "Tool", "file": "tool.zip"}, refresh=True)
        self.assertEqual(b"PK mine", self.read("tool.zip"))

    def test_download_takes_only_tools_an_artifact_uses_and_keeps_what_is_here(self):
        self.put("lolrmm.csv", b"name,v1\n")
        inv = [{"tool_name": "Wanted", "file_pattern": r"^tool\.zip$"}, {"tool_name": "Desk", "file_pattern": r"^unused\.zip$"}]
        self.run_({"name": "Tool", "file": "tool.zip"}, {"name": "Unused", "file": "unused.zip"},
                  {"name": "LOL", "file": "lolrmm.csv"}, inventory=inv, include_optional=True, only={"Wanted"})
        self.assertEqual(["/tool.zip"], Handler.hits)
        self.assertEqual(b"name,v1\n", self.read("lolrmm.csv"))

    def test_a_replaced_release_goes_unless_another_tool_claims_the_file(self):
        def go(**extra):
            self.put("t-1.0.zip", zipped("old"))
            cfg = {"audit_tools": [{"name": "T", "enabled": False, "type": "direct_url", "url": self.url + "t-2.0.zip",
                                    "cache_pattern": r"^t-.*\.zip$"}, *extra.get("more", [])]}
            with mock.patch.dict(os.environ, HOST_TOOLS_PATH=self.dir), \
                    mock.patch.object(T, "load_tools_config", lambda: cfg), \
                    mock.patch.object(T, "ensure_offline_collector_binaries", lambda *a: {}), \
                    mock.patch.object(T, "configure_inventory", lambda *a, **k: {"success": True, "results": {}}):
                self.assertTrue(T.download_and_configure_tools(lambda *a: None, include_optional=False, refresh=True)["success"])
            return sorted(os.listdir(self.dir))
        self.assertEqual(["t-2.0.zip"], go())
        os.remove(os.path.join(self.dir, "t-2.0.zip"))
        loose = {"name": "Loose", "enabled": False, "type": "direct_url", "url": self.url + "x", "cache_pattern": r".*1\.0\.zip$"}
        self.assertIn("t-1.0.zip", go(more=[loose]))

    def test_missing_counts_what_hunts_use_and_could_still_get(self):
        cfg = {"audit_tools": [{"name": "Gone", "type": "direct_url", "url": "http://x/gone.zip"},
                               {"name": "Tool", "type": "direct_url", "url": "http://x/tool.zip"}],
               "velociraptor_inventory": [
                   {"tool_name": n, "file_pattern": p, "enabled": e} for n, p, e in (
                       ("Gone", r"^gone\.zip$", False), ("Tool", r"^tool\.zip$", False), ("Unused", r"^u$", False),
                       ("Default", r"^d$", True), ("VelociraptorDebian", r"^v$", False))]}
        used = {"Gone", "Tool", "Default", "VelociraptorDebian"}
        self.assertEqual(["Gone", "Tool"], T._additional_state(cfg, set(), used, [])[1])
        self.assertEqual(["Tool"], T._additional_state(cfg, set(), used, ["http://x/gone.zip"])[1])
        self.assertEqual([], T._additional_state(cfg, {"tool.zip"}, used, ["http://x/gone.zip"])[1])

    def test_updating_the_default_tools_leaves_the_additional_ones(self):
        self.put("tool.zip", zipped("mine"))
        self.put("lolrmm.csv", b"name,v1\n")
        cfg = {"audit_tools": [{"name": "Tool", "enabled": False, "type": "direct_url", "url": self.url + "tool.zip"},
                               {"name": "LOL", "enabled": True, "type": "direct_url", "url": self.url + "lolrmm.csv"}]}
        with mock.patch.dict(os.environ, HOST_TOOLS_PATH=self.dir), \
                mock.patch.object(T, "load_tools_config", lambda: cfg), \
                mock.patch.object(T, "ensure_offline_collector_binaries", lambda *a: {}), \
                mock.patch.object(T, "configure_inventory", lambda *a, **k: {"success": True, "results": {}}):
            T.download_and_configure_tools(lambda *a: None, include_optional=False, refresh=True, default_only=True)
        self.assertEqual((zipped("mine"), b"name,v2\n"), (self.read("tool.zip"), self.read("lolrmm.csv")))

    def test_versions_leave_out_the_agent_and_anything_unsafe_in_vql(self):
        import contextlib
        rows = [{"name": "JLECmd", "version": "1.5.1"}, {"name": "VelociraptorLinux", "version": "0.77.4"},
                {"name": "Odd", "version": "1' OR '"}]
        fake = {"services.velo_org": mock.Mock(root=contextlib.nullcontext),
                "services.velociraptor_clients": mock.Mock(_query=lambda *a, **k: rows)}
        import services
        with mock.patch.dict(sys.modules, fake), mock.patch.object(services, "velo_org", fake["services.velo_org"], create=True):
            self.assertEqual({"JLECmd": "1.5.1"}, T._tool_versions())

    def test_no_shipped_pattern_matches_another_tools_file(self):
        import yaml
        with open(os.path.join(ROOT, "data/tools_inventory.yaml")) as f:
            cfg = yaml.safe_load(f)
        tools = [t for k, v in cfg.items() if isinstance(v, list) and k != "velociraptor_inventory" for t in v]
        for t in tools:
            if t.get("type") == "direct_url":
                name = t.get("filename") or os.path.basename(T.urlparse(t["url"]).path)
                self.assertEqual([t["name"]], [o["name"] for o in tools if T.existing_tool_file(o, {name})], name)


if __name__ == "__main__":
    unittest.main()
