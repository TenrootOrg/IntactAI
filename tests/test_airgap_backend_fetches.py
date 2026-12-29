"""An air-gapped box (INTACT_AIRGAP=1 in the backend .env, and no internet) does not try to download.

install.sh --package writes the flag; before it, the backend had no way to know,
and the OpenRouter catalog, the tool downloads and the on-demand Velociraptor
fetches each sat out a network timeout before failing. Each now stops at once
and says why. Nothing here touches the network: a fetch that ran would hit the
patched requests.get / urlopen / run_command and fail the test.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import tools_download_service as tds  # noqa: E402
from services import legacy_velociraptor_service as lvs  # noqa: E402
from services import velociraptor_collector_tool as vct  # noqa: E402
from services.llm_catalogs import openrouter  # noqa: E402
from services import connectivity  # noqa: E402


# Records every call and fails it with words the code under test never says:
# with "air-gapped" in this message the old code passed too -- it caught the
# error and repeated it in its own (reviewer, 2026-11-24).
_CALLS = []


def _no_network(*a, **_k):
    _CALLS.append(a)
    raise AssertionError("NETWORK CALLED")


@mock.patch.dict(os.environ, {"INTACT_AIRGAP": "1"})
class AirGapped(unittest.TestCase):
    def setUp(self):
        _CALLS.clear()
        connectivity._air_gap_cache[:] = [0.0, False]
        p = mock.patch.object(connectivity.socket, "create_connection", side_effect=OSError)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        self.assertEqual(_CALLS, [], "an air-gapped box went to the network")

    def test_openrouter_catalog_is_not_fetched(self):
        with mock.patch.object(openrouter.requests, "get", _no_network):
            r = openrouter.refresh_catalog(logger=lambda *a, **k: None)
        self.assertFalse(r["success"])
        self.assertIn("air-gapped", r["error"])

    def test_tools_are_not_downloaded_but_cached_ones_count(self):
        cfg = {"event_log_tools": [
            {"name": "cached", "type": "direct_url", "url": "https://x/c.exe", "filename": "c.exe"},
            {"name": "gh", "type": "github_release", "repo": "a/b", "pattern": r"b\.zip"},
        ]}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(tds.requests, "get", _no_network):
            open(os.path.join(d, "c.exe"), "wb").close()
            r = tds.download_tools_from_config(d, cfg, logger=lambda *a, **k: None)
        self.assertIn("cached", r["already_exists"])
        self.assertIn("gh (air-gapped)", r["skipped"])
        self.assertEqual(r["failed"], [])

    def test_a_package_staged_tool_named_by_its_url_counts(self):
        # lolrmm.csv, autorunsc64.exe, lastactivityview.zip: direct_url entries
        # with no filename/cache_pattern, staged by the package under the URL's
        # last segment (2026-11-24: the box said "not downloading" them).
        cfg = {"event_log_tools": [
            {"name": "lolrmm", "type": "direct_url",
             "url": "https://github.com/mgreen27/DetectRaptor/raw/master/csv/lolrmm.csv"},
        ]}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(tds.requests, "get", _no_network):
            open(os.path.join(d, "lolrmm.csv"), "wb").close()
            r = tds.download_tools_from_config(d, cfg, logger=lambda *a, **k: None)
        self.assertIn("lolrmm", r["already_exists"])
        self.assertEqual(r["skipped"], [])

    def test_legacy_binary_is_not_fetched(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(lvs, "LEGACY_CACHE_DIR", d), \
                mock.patch.object(lvs.urllib.request, "urlopen", _no_network):
            with self.assertRaisesRegex(RuntimeError, "air-gapped"):
                lvs.get_legacy_binary("0.7.1", "windows-amd64", source="online")

    def test_collector_is_not_fetched(self):
        with mock.patch.object(vct, "run_command", _no_network), \
                mock.patch.object(vct.os, "makedirs"), \
                mock.patch.object(vct.os.path, "exists", return_value=False):
            r = vct._ensure_velociraptor_collector_tool("0.77.3", source="github")
        self.assertFalse(r["success"])
        self.assertIn("air-gapped", r["error"])

    def test_a_package_install_that_has_internet_now_is_not_air_gapped(self):
        # The flag says how Intact was installed; it kept a server offline for good.
        self.assertTrue(connectivity.air_gapped())
        with mock.patch.object(connectivity.socket, "create_connection") as net:
            self.assertTrue(connectivity.air_gapped(), "the answer is kept for a minute")
            connectivity._air_gap_cache[0] -= 61
            self.assertFalse(connectivity.air_gapped())
            net.assert_called_once()
            with mock.patch.object(openrouter.requests, "get") as get:
                get.return_value.json.return_value = {"data": []}
                with mock.patch.object(openrouter.store, "write", return_value={"model_count": 0}):
                    openrouter.refresh_catalog(logger=lambda *a, **k: None)
                get.assert_called_once()

    def test_an_online_install_is_never_probed(self):
        with mock.patch.dict(os.environ, {"INTACT_AIRGAP": "0"}), \
                mock.patch.object(connectivity.socket, "create_connection", _no_network):
            self.assertFalse(connectivity.air_gapped())

    def test_collector_of_the_last_release_that_has_it(self):
        # Velociraptor 0.77.6 was published without the file, and it was also "latest".
        with tempfile.TemporaryDirectory() as d:
            dest, asked, registered = os.path.join(d, "velociraptor-collector"), [], []

            def run(cmd, **k):
                asked.append(cmd.rsplit("/", 2)[1])
                if "v0.77.6" in cmd:
                    return {"success": False, "error": "404"}
                with open(dest, "wb") as f:
                    f.write(b"#" * 79878)
                return {"success": True}

            def docker(cmd, **k):
                registered.append(cmd)
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.dict(os.environ, {"INTACT_AIRGAP": "0"}), \
                    mock.patch.object(vct, "run_command", run), \
                    mock.patch.object(vct.subprocess, "run", docker), \
                    mock.patch.object(vct.os, "makedirs"), \
                    mock.patch.object(vct.os.path, "join", return_value=dest):
                r = vct._ensure_velociraptor_collector_tool("0.77.6", source="github")
        self.assertEqual((r["success"], r["registered"]), (True, True))
        self.assertEqual(asked, ["v0.77.6", "v" + vct.COLLECTOR_FALLBACK_VERSION])
        # A second copy started with --config does not reach the running server.
        self.assertIn("--api_config", registered[0])
        self.assertNotIn("--config", registered[0])



if __name__ == "__main__":
    unittest.main()
